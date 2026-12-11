'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const { createServer } = require('../src/server');
const { validateOutboundUrl, verifyAuditChain, scrubSecrets } = require('../src/security');
const {
  WhistleForgeClient,
  verifyCertificateOffline,
  requireHotlineComplianceGate,
  whistleForgeWebhookMiddleware,
} = require('../sdk');

const ADMIN_KEY = 'wf_adm_demo_2026';
const BOARD_KEY = 'wf_inv_board_2026';
const OMBUDS_KEY = 'wf_inv_ombuds_2026';
const CFO_KEY = 'wf_inv_cfo_2026';
const AUDITOR_KEY = 'wf_aud_demo_2026';

function rawHttpRequest(baseUrl, method, routePath, { headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(`${baseUrl}${routePath}`);
    const bodyBuf =
      body === undefined
        ? null
        : Buffer.isBuffer(body)
        ? body
        : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body), 'utf8');
    const reqHeaders = { ...headers };
    if (bodyBuf && !reqHeaders['Content-Type']) {
      reqHeaders['Content-Type'] = 'application/json';
    }
    if (bodyBuf) {
      reqHeaders['Content-Length'] = bodyBuf.length;
    }
    const req = http.request(
      {
        hostname: parsed.hostname,
        port: parsed.port,
        path: `${parsed.pathname}${parsed.search}`,
        method,
        headers: reqHeaders,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const rawBuffer = Buffer.concat(chunks);
          const rawText = rawBuffer.toString('utf8');
          let json = null;
          try {
            json = rawText ? JSON.parse(rawText) : null;
          } catch {
            // non-JSON
          }
          resolve({ status: res.statusCode, headers: res.headers, buffer: rawBuffer, text: rawText, json });
        });
      }
    );
    req.on('error', reject);
    if (bodyBuf) req.write(bodyBuf);
    req.end();
  });
}

test('WhistleForge Commercial Verification Suite (38 tests)', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'whistleforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');

  const server = createServer({ dataFile, allowLocalhostWebhooks: true });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  // Local webhook receiver server for live HMAC delivery & replay tests
  const receivedWebhooks = [];
  const hookReceiver = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      receivedWebhooks.push({ headers: req.headers, rawBody });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
  });
  await new Promise((resolve) => hookReceiver.listen(0, '127.0.0.1', resolve));
  const hookPort = hookReceiver.address().port;
  const hookUrl = `http://127.0.0.1:${hookPort}/webhook`;

  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    await new Promise((resolve) => hookReceiver.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  let createdCaseId = null;
  let createdCaseCode = null;
  let createdAccessKey = null;
  let intakeCert = null;
  let createdVaultId = null;
  let createdPortalLink = null;
  let createdWaiverId = null;
  let createdWebhook = null;
  let createdRetaliationId = null;

  await t.test('1. Health, Zero-IP policy flag & public channel info work without API key', async () => {
    const health = await rawHttpRequest(baseUrl, 'GET', '/health');
    assert.equal(health.status, 200);
    assert.equal(health.json.product, 'WhistleForge');
    assert.equal(health.json.zeroIpPolicy, true);
    assert.equal(health.json.auditChainValid, true);

    const info = await rawHttpRequest(baseUrl, 'GET', '/api/public/channel-info');
    assert.equal(info.status, 200);
    assert.equal(info.json.zeroIpPolicy, true);
    assert.ok(info.json.jurisdictions.some((j) => j.code === 'EU_2019_1937'));
    assert.ok(info.json.jurisdictions.some((j) => j.code === 'US_SOX_301'));
  });

  await t.test('2. Auth & RBAC enforcement blocks missing keys (401) and auditor writes (403)', async () => {
    const noKey = await rawHttpRequest(baseUrl, 'GET', '/api/overview');
    assert.equal(noKey.status, 401);

    const badKey = await rawHttpRequest(baseUrl, 'GET', '/api/overview', { headers: { 'X-API-Key': 'invalid_key' } });
    assert.equal(badKey.status, 401);

    const audWrite = await rawHttpRequest(baseUrl, 'POST', '/api/investigators', {
      headers: { 'X-API-Key': AUDITOR_KEY },
      body: { name: 'Blocked', email: 'b@example.com' },
    });
    assert.equal(audWrite.status, 403);
    assert.equal(audWrite.json.code, 'FORBIDDEN_ROLE');
  });

  await t.test('3. Prototype pollution payloads are rejected with 400 PROTOTYPE_POLLUTION_BLOCKED', async () => {
    const res = await rawHttpRequest(baseUrl, 'POST', '/api/public/intake', {
      body: '{"title":"Test Pollution","narrative":"A sufficiently long narrative for testing security.","__proto__":{"polluted":true}}',
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('4. Zero-IP anonymous intake strips metadata, encrypts narrative in vault & issues WFIN1 cert', async () => {
    const res = await rawHttpRequest(baseUrl, 'POST', '/api/public/intake', {
      headers: {
        'X-Forwarded-For': '203.0.113.77',
        'User-Agent': 'SecretReporterBrowser/99.0',
        Referer: 'https://intranet.internal/hr',
      },
      body: {
        title: 'Suspected Bribery in EU Cloud Vendor Renewal',
        narrative:
          'Author: jane.doe@company.com\nGPSLatitude: 52.5200\nDuring vendor renewal, kickback invoices were routed through a shell consultancy controlled by an executive.',
        evidenceNotes: 'PO #EU-9912 dated Nov 2026.',
        jurisdiction: 'EU_2019_1937',
        category: 'bribery_corruption',
        implicatedPersons: ['Victor Sterling'],
        implicatedDepartments: ['Finance'],
      },
    });
    assert.equal(res.status, 201);
    assert.match(res.json.accessKey, /^WF-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/);
    assert.equal(res.json.boardAuditEscalated, true);
    assert.equal(res.json.recusedCount, 1);
    assert.ok(res.json.strippedMetadataTags.includes('DOC_AUTHOR'));
    assert.ok(res.json.strippedMetadataTags.includes('EXIF_GPS'));
    assert.equal(res.json.intakeCertificate.version, 'WFIN1');

    createdCaseId = res.json.caseId;
    createdCaseCode = res.json.caseCode;
    createdAccessKey = res.json.accessKey;
    intakeCert = res.json.intakeCertificate;

    // Confirm zero plaintext narrative & zero plaintext access key on disk
    const diskText = fs.readFileSync(dataFile, 'utf8');
    assert.equal(diskText.includes('kickback invoices were routed through a shell consultancy'), false);
    assert.equal(diskText.includes(createdAccessKey), false);
  });

  await t.test('5. Zero-IP guarantee: audit log and state never persist reporter IP, UA, or Access Key', async () => {
    const diskText = fs.readFileSync(dataFile, 'utf8');
    assert.equal(diskText.includes('203.0.113.77'), false);
    assert.equal(diskText.includes('SecretReporterBrowser/99.0'), false);
    assert.equal(diskText.includes('jane.doe@company.com'), false);
  });

  await t.test('6. Anonymous reporter mailbox unlocks with valid credentials and rejects wrong Access Key (401)', async () => {
    const bad = await rawHttpRequest(baseUrl, 'POST', '/api/public/mailbox/open', {
      body: { caseCode: createdCaseCode, accessKey: 'WF-XXXX-XXXX-XXXX-XXXX' },
    });
    assert.equal(bad.status, 401);
    assert.equal(bad.json.code, 'INVALID_REPORTER_CREDENTIALS');

    const ok = await rawHttpRequest(baseUrl, 'POST', '/api/public/mailbox/open', {
      body: { caseCode: createdCaseCode, accessKey: createdAccessKey },
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.mailbox.caseCode, createdCaseCode);
    assert.equal(ok.json.mailbox.recusalCount, 1);
    assert.ok(ok.json.mailbox.intakeSummary.narrative.includes('[METADATA_STRIPPED:DOC_AUTHOR]'));
  });

  await t.test('7. Two-way encrypted dialogue + statutory 7-day auto-acknowledgement certificate (WFAK1)', async () => {
    const repMsg = await rawHttpRequest(baseUrl, 'POST', '/api/public/mailbox/message', {
      body: {
        caseCode: createdCaseCode,
        accessKey: createdAccessKey,
        body: 'Adding bank transfer reference #TR-4481 for independent audit review.',
      },
    });
    assert.equal(repMsg.status, 201);

    const invReply = await rawHttpRequest(baseUrl, 'POST', `/api/cases/${createdCaseId}/messages`, {
      headers: { 'X-API-Key': BOARD_KEY },
      body: { body: 'Thank you. Board Audit Committee has opened an independent forensic ledger review.' },
    });
    assert.equal(invReply.status, 201);
    assert.ok(invReply.json.ackCertificate);
    assert.equal(invReply.json.ackCertificate.version, 'WFAK1');

    const mb = await rawHttpRequest(baseUrl, 'POST', '/api/public/mailbox/open', {
      body: { caseCode: createdCaseCode, accessKey: createdAccessKey },
    });
    assert.equal(mb.status, 200);
    assert.equal(mb.json.mailbox.messages.length, 2);
    assert.equal(mb.json.mailbox.sla.ackStatus, 'MET');
  });

  await t.test('8. Statutory jurisdiction SLA windows (EU 7d/90d vs SOX 7d/60d) compute accurately', async () => {
    const detail = await rawHttpRequest(baseUrl, 'GET', `/api/cases/${createdCaseId}`, {
      headers: { 'X-API-Key': BOARD_KEY },
    });
    assert.equal(detail.status, 200);
    const diffAckDays = Math.round(
      (new Date(detail.json.case.ackDueAt).getTime() - new Date(detail.json.case.submittedAt).getTime()) / 86400000
    );
    const diffFbDays = Math.round(
      (new Date(detail.json.case.feedbackDueAt).getTime() - new Date(detail.json.case.submittedAt).getTime()) / 86400000
    );
    assert.equal(diffAckDays, 7);
    assert.equal(diffFbDays, 90);
  });

  await t.test('9. Automatic COI Ethical Wall recuses implicated VP Finance and issues WFRC1 cert', async () => {
    const detail = await rawHttpRequest(baseUrl, 'GET', `/api/cases/${createdCaseId}`, {
      headers: { 'X-API-Key': BOARD_KEY },
    });
    assert.equal(detail.status, 200);
    assert.equal(detail.json.case.recusals.length, 1);
    assert.equal(detail.json.case.recusals[0].investigatorId, 'inv_cfo');
    assert.equal(detail.json.case.assignedInvestigatorId, 'inv_board');
  });

  await t.test('10. Hard Ethical Wall blocks recused VP Finance from list leakage, case read, reply & vault decrypt (403)', async () => {
    const listRes = await rawHttpRequest(baseUrl, 'GET', '/api/cases', { headers: { 'X-API-Key': CFO_KEY } });
    assert.equal(listRes.status, 200);
    const item = listRes.json.cases.find((c) => c.id === createdCaseId);
    assert.equal(item.recusedForActor, true);
    assert.ok(item.title.includes('ETHICAL WALL REDACTED'));

    const detailRes = await rawHttpRequest(baseUrl, 'GET', `/api/cases/${createdCaseId}`, {
      headers: { 'X-API-Key': CFO_KEY },
    });
    assert.equal(detailRes.status, 403);
    assert.equal(detailRes.json.code, 'CONFLICT_OF_INTEREST_RECUSED');

    const replyRes = await rawHttpRequest(baseUrl, 'POST', `/api/cases/${createdCaseId}/messages`, {
      headers: { 'X-API-Key': CFO_KEY },
      body: { body: 'Unauthorized peek attempt' },
    });
    assert.equal(replyRes.status, 403);
    assert.equal(replyRes.json.code, 'CONFLICT_OF_INTEREST_RECUSED');

    const boardDetail = await rawHttpRequest(baseUrl, 'GET', `/api/cases/${createdCaseId}`, {
      headers: { 'X-API-Key': BOARD_KEY },
    });
    const narrativeVaultId = boardDetail.json.case.narrativeVaultId;
    const vaultTry = await rawHttpRequest(baseUrl, 'POST', `/api/vault/artifacts/${narrativeVaultId}/decrypt`, {
      headers: { 'X-API-Key': CFO_KEY },
      body: { reason: 'Trying to bypass ethical wall via vault API' },
    });
    assert.equal(vaultTry.status, 403);
    assert.equal(vaultTry.json.code, 'CONFLICT_OF_INTEREST_RECUSED');
  });

  await t.test('11. Assigning a recused investigator is blocked with 409 ASSIGNEE_RECUSED', async () => {
    const res = await rawHttpRequest(baseUrl, 'POST', `/api/cases/${createdCaseId}/assign`, {
      headers: { 'X-API-Key': BOARD_KEY },
      body: { investigatorId: 'inv_cfo' },
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.code, 'ASSIGNEE_RECUSED');
  });

  await t.test('12. Manual COI recusal enforces wall, reassigns if needed & issues WFRC1 cert', async () => {
    const res = await rawHttpRequest(baseUrl, 'POST', `/api/cases/${createdCaseId}/recuse`, {
      headers: { 'X-API-Key': BOARD_KEY },
      body: { investigatorId: 'inv_cco', reason: 'Personal acquaintance with vendor director declared voluntarily.' },
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.certificate.version, 'WFRC1');

    const ccoBlocked = await rawHttpRequest(baseUrl, 'GET', `/api/cases/${createdCaseId}`, {
      headers: { 'X-API-Key': ADMIN_KEY },
    });
    assert.equal(ccoBlocked.status, 403);
    assert.equal(ccoBlocked.json.code, 'CONFLICT_OF_INTEREST_RECUSED');
  });

  await t.test('13. Statutory feedback deadline extension enforces EU cap <= 90 days', async () => {
    const ok = await rawHttpRequest(baseUrl, 'POST', `/api/cases/${createdCaseId}/extend`, {
      headers: { 'X-API-Key': BOARD_KEY },
      body: { extraDays: 45, justification: 'Cross-border subsidiary bank forensic subpoena in progress.' },
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.case.extensionDaysUsed, 45);

    const overCap = await rawHttpRequest(baseUrl, 'POST', `/api/cases/${createdCaseId}/extend`, {
      headers: { 'X-API-Key': BOARD_KEY },
      body: { extraDays: 60, justification: 'Attempting to exceed the 90-day statutory extension limit.' },
    });
    assert.equal(overCap.status, 409);
    assert.equal(overCap.json.code, 'STATUTORY_EXTENSION_CAP_EXCEEDED');
  });

  await t.test('14. Dual-Control SoD Case Closure blocks self-approval (409) and issues WFCL1 on second officer approval', async () => {
    const prop = await rawHttpRequest(baseUrl, 'POST', `/api/cases/${createdCaseId}/propose-closure`, {
      headers: { 'X-API-Key': OMBUDS_KEY },
      body: {
        outcome: 'substantiated',
        remediationSummary: 'Vendor terminated, external audit report delivered, and procurement signoff threshold tightened.',
      },
    });
    assert.equal(prop.status, 200);
    assert.equal(prop.json.dualControlRequired, true);

    const selfApprove = await rawHttpRequest(baseUrl, 'POST', `/api/cases/${createdCaseId}/approve-closure`, {
      headers: { 'X-API-Key': OMBUDS_KEY },
    });
    assert.equal(selfApprove.status, 409);
    assert.equal(selfApprove.json.code, 'SELF_APPROVAL_FORBIDDEN');

    const dualApprove = await rawHttpRequest(baseUrl, 'POST', `/api/cases/${createdCaseId}/approve-closure`, {
      headers: { 'X-API-Key': BOARD_KEY },
    });
    assert.equal(dualApprove.status, 200);
    assert.equal(dualApprove.json.caseSummary.status, 'closed');
    assert.equal(dualApprove.json.certificate.version, 'WFCL1');
  });

  await t.test('15. Post-report 30/60/90/180-day Anti-Retaliation check-ins auto-scheduled and completable', async () => {
    const ret = await rawHttpRequest(baseUrl, 'GET', '/api/retaliation', { headers: { 'X-API-Key': BOARD_KEY } });
    assert.equal(ret.status, 200);
    const caseCheckins = ret.json.checkins.filter((c) => c.caseId === createdCaseId);
    assert.equal(caseCheckins.length, 4);

    const complete = await rawHttpRequest(baseUrl, 'POST', `/api/retaliation/checkins/${caseCheckins[0].id}/complete`, {
      headers: { 'X-API-Key': BOARD_KEY },
      body: { welfareStatus: 'no_adverse_action', notes: 'Anonymous day-30 welfare confirmation clean.' },
    });
    assert.equal(complete.status, 200);
    assert.equal(complete.json.checkin.status, 'completed');
  });

  await t.test('16. Anonymous mailbox Anti-Retaliation alert escalates to Board & blocks Compliance Gate (409)', async () => {
    const alert = await rawHttpRequest(baseUrl, 'POST', '/api/public/mailbox/retaliation', {
      body: {
        caseCode: createdCaseCode,
        accessKey: createdAccessKey,
        actionType: 'sudden_negative_pip',
        description: 'Placed on sudden 14-day performance plan immediately after whistleblower report was filed.',
      },
    });
    assert.equal(alert.status, 201);
    assert.equal(alert.json.incident.hrFreezeEnforced, true);
    createdRetaliationId = alert.json.incident.id;

    const gate = await rawHttpRequest(baseUrl, 'POST', '/api/gate/evaluate', {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {},
    });
    assert.equal(gate.status, 409);
    assert.equal(gate.json.decision, 'BLOCK');
    assert.ok(gate.json.blockers.some((b) => b.code === 'UNMITIGATED_RETALIATION_INCIDENT'));
  });

  await t.test('17. Mitigating Retaliation Incident issues WFRT1 certificate and restores Gate to ALLOW', async () => {
    const res = await rawHttpRequest(baseUrl, 'POST', `/api/retaliation/incidents/${createdRetaliationId}/resolve`, {
      headers: { 'X-API-Key': BOARD_KEY },
      body: { resolutionSummary: 'Board Audit Committee revoked retaliatory PIP and issued formal non-retaliation directive.' },
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.certificate.version, 'WFRT1');

    const gate = await rawHttpRequest(baseUrl, 'POST', '/api/gate/evaluate', {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {},
    });
    assert.equal(gate.status, 200);
    assert.equal(gate.json.decision, 'ALLOW');
  });

  await t.test('18. Dual-Control Governance Waiver blocks self-approval (409) and issues WFWA1 cert', async () => {
    const reqWav = await rawHttpRequest(baseUrl, 'POST', '/api/waivers', {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { title: 'Temporary Cross-Border Subpoena Hold', reason: 'External counsel requested 15-day extension hold pending court order.' },
    });
    assert.equal(reqWav.status, 201);
    createdWaiverId = reqWav.json.waiver.id;

    const selfApp = await rawHttpRequest(baseUrl, 'POST', `/api/waivers/${createdWaiverId}/approve`, {
      headers: { 'X-API-Key': ADMIN_KEY },
    });
    assert.equal(selfApp.status, 409);
    assert.equal(selfApp.json.code, 'SELF_APPROVAL_FORBIDDEN');

    const dualApp = await rawHttpRequest(baseUrl, 'POST', `/api/waivers/${createdWaiverId}/approve`, {
      headers: { 'X-API-Key': BOARD_KEY },
    });
    assert.equal(dualApp.status, 200);
    assert.equal(dualApp.json.certificate.version, 'WFWA1');
  });

  await t.test('19. AES-256-GCM AAD Vault requires audit reason, decrypts cleanly & detects ciphertext tamper (422)', async () => {
    const stored = await rawHttpRequest(baseUrl, 'POST', '/api/vault/artifacts', {
      headers: { 'X-API-Key': BOARD_KEY },
      body: {
        title: 'Forensic Wire Transfer Ledger',
        category: 'forensic_evidence',
        content: 'CONFIDENTIAL_WIRE_ID_99812_EUR_180000',
        legalHold: true,
      },
    });
    assert.equal(stored.status, 201);
    createdVaultId = stored.json.artifact.id;

    const noReason = await rawHttpRequest(baseUrl, 'POST', `/api/vault/artifacts/${createdVaultId}/decrypt`, {
      headers: { 'X-API-Key': BOARD_KEY },
      body: { reason: 'short' },
    });
    assert.equal(noReason.status, 400);
    assert.equal(noReason.json.code, 'DECRYPT_REASON_REQUIRED');

    const okDec = await rawHttpRequest(baseUrl, 'POST', `/api/vault/artifacts/${createdVaultId}/decrypt`, {
      headers: { 'X-API-Key': BOARD_KEY },
      body: { reason: 'Board Audit Committee forensic verification review' },
    });
    assert.equal(okDec.status, 200);
    assert.equal(okDec.json.artifact.content, 'CONFIDENTIAL_WIRE_ID_99812_EUR_180000');

    // Tamper test on a temporary artifact
    const tamperTarget = await rawHttpRequest(baseUrl, 'POST', '/api/vault/artifacts', {
      headers: { 'X-API-Key': BOARD_KEY },
      body: { title: 'Tamper Probe', content: 'ORIGINAL_PAYLOAD' },
    });
    const rawState = server.getStateForTest();
    const rawArt = rawState.vault.artifacts.find((a) => a.id === tamperTarget.json.artifact.id);
    rawArt.dataCiphertextHex = (rawArt.dataCiphertextHex[0] === 'a' ? 'b' : 'a') + rawArt.dataCiphertextHex.slice(1);

    const tamperRes = await rawHttpRequest(baseUrl, 'POST', `/api/vault/artifacts/${tamperTarget.json.artifact.id}/decrypt`, {
      headers: { 'X-API-Key': BOARD_KEY },
      body: { reason: 'Checking tamper detection integrity' },
    });
    assert.equal(tamperRes.status, 422);
    assert.equal(tamperRes.json.code, 'VAULT_TAMPER_DETECTED');
  });

  await t.test('20. Vault KEK Rotation re-wraps all DEKs cleanly while preserving decryption', async () => {
    const rot = await rawHttpRequest(baseUrl, 'POST', '/api/vault/rotate-kek', {
      headers: { 'X-API-Key': ADMIN_KEY },
    });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.rewrappedCount >= 1);

    const decAfter = await rawHttpRequest(baseUrl, 'POST', `/api/vault/artifacts/${createdVaultId}/decrypt`, {
      headers: { 'X-API-Key': BOARD_KEY },
      body: { reason: 'Verify post-KEK-rotation decryption integrity' },
    });
    assert.equal(decAfter.status, 200);
    assert.equal(decAfter.json.artifact.kekId, rot.json.activeKekId);
    assert.equal(decAfter.json.artifact.content, 'CONFIDENTIAL_WIRE_ID_99812_EUR_180000');
  });

  await t.test('21. Vault Legal Hold blocks shredding (409); releasing hold allows GDPR Art. 17 crypto-shredding (410)', async () => {
    const blocked = await rawHttpRequest(baseUrl, 'POST', `/api/vault/artifacts/${createdVaultId}/shred`, {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { reason: 'Attempting purge during hold' },
    });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.json.code, 'LEGAL_HOLD_ACTIVE');

    const release = await rawHttpRequest(baseUrl, 'POST', `/api/vault/artifacts/${createdVaultId}/legal-hold`, {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { enabled: false },
    });
    assert.equal(release.status, 200);

    const shredded = await rawHttpRequest(baseUrl, 'POST', `/api/vault/artifacts/${createdVaultId}/shred`, {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { reason: 'GDPR Art. 17 retention expiry completed' },
    });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.artifact.shredded, true);

    const afterShred = await rawHttpRequest(baseUrl, 'POST', `/api/vault/artifacts/${createdVaultId}/decrypt`, {
      headers: { 'X-API-Key': BOARD_KEY },
      body: { reason: 'Verify shredded artifact returns 410 Gone' },
    });
    assert.equal(afterShred.status, 410);
    assert.equal(afterShred.json.code, 'ARTIFACT_SHREDDED');
  });

  await t.test('22. Dual-key Ed25519 JWKS rotation preserves offline verification of both old and new certificates', async () => {
    const rot = await rawHttpRequest(baseUrl, 'POST', '/api/keys/rotate', { headers: { 'X-API-Key': ADMIN_KEY } });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.jwks.keys.length >= 2);

    const newPosture = await rawHttpRequest(baseUrl, 'POST', '/api/certificates/posture', {
      headers: { 'X-API-Key': ADMIN_KEY },
    });
    assert.equal(newPosture.status, 201);
    assert.equal(newPosture.json.certificate.kid, rot.json.activeKid);

    const jwks = (await rawHttpRequest(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const oldVerify = verifyCertificateOffline(intakeCert, jwks);
    const newVerify = verifyCertificateOffline(newPosture.json.certificate, jwks);
    assert.equal(oldVerify.valid, true);
    assert.equal(newVerify.valid, true);
    assert.notEqual(oldVerify.kid, newVerify.kid);
  });

  await t.test('23. Tampered certificate payload fails offline Ed25519 verification (PAYLOAD_HASH_MISMATCH)', async () => {
    const jwks = (await rawHttpRequest(baseUrl, 'GET', '/.well-known/jwks.json')).json;
    const tampered = JSON.parse(JSON.stringify(intakeCert));
    tampered.payload.severity = 'low';
    const check = verifyCertificateOffline(tampered, jwks);
    assert.equal(check.valid, false);
    assert.equal(check.reason, 'PAYLOAD_HASH_MISMATCH');
  });

  await t.test('24. Zero-Leakage PIN-gated Board Audit Committee Portal (WFBP1) verifies PIN, serves report & revokes JTI', async () => {
    const created = await rawHttpRequest(baseUrl, 'POST', '/api/portal-links', {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { label: 'Independent External Audit Briefing', pin: '884422', ttlHours: 24 },
    });
    assert.equal(created.status, 201);
    createdPortalLink = created.json.portalLink;

    const badPin = await rawHttpRequest(baseUrl, 'POST', '/api/portal/verify', {
      body: { token: createdPortalLink.token, pin: '000000' },
    });
    assert.equal(badPin.status, 401);
    assert.equal(badPin.json.code, 'PORTAL_INVALID_PIN');

    const okPin = await rawHttpRequest(baseUrl, 'POST', '/api/portal/verify', {
      body: { token: createdPortalLink.token, pin: '884422' },
    });
    assert.equal(okPin.status, 200);
    assert.equal(okPin.json.verified, true);
    assert.equal(JSON.stringify(okPin.json.snapshot).includes('kickback invoices'), false);

    const htmlPack = await rawHttpRequest(
      baseUrl,
      'GET',
      `/api/portal/report.html?token=${encodeURIComponent(createdPortalLink.token)}&pin=884422`
    );
    assert.equal(htmlPack.status, 200);
    assert.ok(htmlPack.text.includes('WhistleForge'));

    const revoked = await rawHttpRequest(baseUrl, 'POST', `/api/portal-links/${createdPortalLink.id}/revoke`, {
      headers: { 'X-API-Key': ADMIN_KEY },
    });
    assert.equal(revoked.status, 200);

    const afterRevoke = await rawHttpRequest(baseUrl, 'POST', '/api/portal/verify', {
      body: { token: createdPortalLink.token, pin: '884422' },
    });
    assert.equal(afterRevoke.status, 401);
    assert.equal(afterRevoke.json.code, 'TOKEN_REVOKED');
  });

  await t.test('25. Statutory Radar Sweep detects overdue 7-day statutory acknowledgement breach', async () => {
    const rawState = server.getStateForTest();
    const openCase = rawState.cases.find((c) => c.id === 'cas_demo_eu');
    const savedDue = openCase.ackDueAt;
    openCase.ackDueAt = new Date(Date.now() - 3600 * 1000).toISOString();

    const sweep = await rawHttpRequest(baseUrl, 'POST', '/api/radar/sweep', {
      headers: { 'X-API-Key': ADMIN_KEY },
    });
    assert.equal(sweep.status, 200);
    assert.ok(sweep.json.sweep.alerts.some((a) => a.type === 'sla.ack_breached' && a.caseCode === openCase.caseCode));

    // Restore so subsequent compliance-gate ALLOW tests stay deterministic
    openCase.ackDueAt = savedDue;
  });

  await t.test('26. Protocol-first hardened SSRF defense blocks file://, gopher://, creds, decimal/hex, mapped IPv6 & metadata IPs', async () => {
    assert.equal(validateOutboundUrl('file:///etc/passwd').code, 'SSRF_PROTOCOL_BLOCKED');
    assert.equal(validateOutboundUrl('gopher://127.0.0.1:6379/_INFO').code, 'SSRF_PROTOCOL_BLOCKED');
    assert.equal(validateOutboundUrl('https://user:pass@hooks.example.com/wh').code, 'SSRF_CREDENTIALS_BLOCKED');
    assert.equal(validateOutboundUrl('http://2130706433/admin').code, 'SSRF_NUMERIC_HOST_BLOCKED');
    assert.equal(validateOutboundUrl('http://0x7f000001/admin').code, 'SSRF_NUMERIC_HOST_BLOCKED');
    assert.equal(validateOutboundUrl('http://[::ffff:169.254.169.254]/latest/meta-data/').code, 'SSRF_METADATA_BLOCKED');
    assert.equal(validateOutboundUrl('http://169.254.169.254/latest/meta-data/').code, 'SSRF_METADATA_BLOCKED');
    assert.equal(validateOutboundUrl('http://10.0.0.5/internal').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://[fd00::1]/secret').code, 'SSRF_IPV6_BLOCKED');
    assert.equal(validateOutboundUrl('https://hooks.example.com/whistleforge').ok, true);
  });

  await t.test('27. Live HMAC webhook delivery, dual-secret rotation (v1 + v1_prev) & 1-click replay', async () => {
    const reg = await rawHttpRequest(baseUrl, 'POST', '/api/webhooks', {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { name: 'Local Test SIEM', url: hookUrl, events: ['*'] },
    });
    assert.equal(reg.status, 201);
    createdWebhook = reg.json.webhook;
    const oldSecret = createdWebhook.secret;

    const rot = await rawHttpRequest(baseUrl, 'POST', `/api/webhooks/${createdWebhook.id}/rotate-secret`, {
      headers: { 'X-API-Key': ADMIN_KEY },
    });
    assert.equal(rot.status, 200);
    const newSecret = rot.json.webhook.secret;
    assert.notEqual(oldSecret, newSecret);

    // Trigger live delivery via public anonymous intake
    await rawHttpRequest(baseUrl, 'POST', '/api/public/intake', {
      body: {
        title: 'Webhook Trigger Compliance Report',
        narrative: 'Testing live dual-signed webhook dispatch upon anonymous report submission.',
        jurisdiction: 'EU_2019_1937',
        category: 'other_compliance',
      },
    });
    assert.ok(receivedWebhooks.length >= 1);
    const last = receivedWebhooks[receivedWebhooks.length - 1];
    const sigHeader = last.headers['x-whistleforge-signature'];
    assert.ok(sigHeader.includes('v1='));
    assert.ok(sigHeader.includes('v1_prev='));

    // Both old and new secrets verify via middleware
    let oldVerified = false;
    whistleForgeWebhookMiddleware({ secret: oldSecret })(
      { headers: { 'x-whistleforge-signature': sigHeader }, rawBody: last.rawBody },
      { setHeader() {}, end() {} },
      () => {
        oldVerified = true;
      }
    );
    let newVerified = false;
    whistleForgeWebhookMiddleware({ secret: newSecret })(
      { headers: { 'x-whistleforge-signature': sigHeader }, rawBody: last.rawBody },
      { setHeader() {}, end() {} },
      () => {
        newVerified = true;
      }
    );
    assert.equal(oldVerified, true);
    assert.equal(newVerified, true);

    const whList = await rawHttpRequest(baseUrl, 'GET', '/api/webhooks', { headers: { 'X-API-Key': ADMIN_KEY } });
    const deliveryId = whList.json.deliveries[0].id;
    const beforeCount = receivedWebhooks.length;
    const replayed = await rawHttpRequest(baseUrl, 'POST', `/api/webhooks/deliveries/${deliveryId}/replay`, {
      headers: { 'X-API-Key': ADMIN_KEY },
    });
    assert.equal(replayed.status, 200);
    assert.equal(replayed.json.delivery.status, 'delivered');
    assert.equal(receivedWebhooks.length, beforeCount + 1);
  });

  await t.test('28. Live Server-Sent Events (/api/events) streams real-time sanitized notifications', async () => {
    const receivedChunks = [];
    await new Promise((resolve, reject) => {
      const req = http.get(`${baseUrl}/api/events?apiKey=${ADMIN_KEY}`, (res) => {
        assert.equal(res.statusCode, 200);
        res.on('data', (chunk) => {
          const text = chunk.toString('utf8');
          receivedChunks.push(text);
          if (text.includes('event: connected')) {
            rawHttpRequest(baseUrl, 'POST', '/api/radar/sweep', { headers: { 'X-API-Key': ADMIN_KEY } }).catch(reject);
          }
          if (text.includes('event: radar.swept')) {
            req.destroy();
            resolve();
          }
        });
      });
      req.on('error', (err) => {
        if (err.code === 'ECONNRESET') resolve();
        else reject(err);
      });
    });
    const combined = receivedChunks.join('');
    assert.ok(combined.includes('event: connected'));
    assert.ok(combined.includes('event: radar.swept'));
  });

  await t.test('29. Raw wire-byte UTF-8 BOM (0xEF 0xBB 0xBF) & CSV formula neutralization on all CSV exports', async () => {
    const rawState = server.getStateForTest();
    const formulaCase = rawState.cases[0];
    const savedCategory = formulaCase.category;
    formulaCase.category = '=HYPERLINK("http://evil.example","click")';

    for (const ep of ['/api/exports/cases.csv', '/api/exports/recusals.csv', '/api/exports/audit.csv']) {
      const res = await rawHttpRequest(baseUrl, 'GET', ep, { headers: { 'X-API-Key': AUDITOR_KEY } });
      assert.equal(res.status, 200);
      assert.equal(res.buffer[0], 0xef);
      assert.equal(res.buffer[1], 0xbb);
      assert.equal(res.buffer[2], 0xbf);
      if (ep === '/api/exports/cases.csv') {
        assert.ok(res.text.includes("'=HYPERLINK"));
      }
    }
    formulaCase.category = savedCategory;
  });

  await t.test('30. XSS-safe printable A4 Board Audit HTML pack escapes injected script payloads', async () => {
    const rawState = server.getStateForTest();
    const savedName = rawState.workspace.name;
    rawState.workspace.name = 'NordicCloud <script>alert("xss")</script> GmbH';
    const res = await rawHttpRequest(baseUrl, 'GET', '/api/exports/board-pack.html', {
      headers: { 'X-API-Key': AUDITOR_KEY },
    });
    assert.equal(res.status, 200);
    assert.equal(res.text.includes('<script>alert("xss")</script>'), false);
    assert.ok(res.text.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
    rawState.workspace.name = savedName;
  });

  await t.test('31. Tamper-evident SHA-256 Audit Chain detects mutation & triggers Gate AUDIT_CHAIN_TAMPERED', async () => {
    const rawState = server.getStateForTest();
    assert.equal(verifyAuditChain(rawState).valid, true);

    const target = rawState.auditLog[1];
    const origAction = target.action;
    target.action = 'FORGED_ACTION';

    const broken = verifyAuditChain(rawState);
    assert.equal(broken.valid, false);
    assert.equal(broken.reason, 'ENTRY_HASH_TAMPERED');

    const gate = await rawHttpRequest(baseUrl, 'POST', '/api/gate/evaluate', {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {},
    });
    assert.equal(gate.status, 409);
    assert.ok(gate.json.blockers.some((b) => b.code === 'AUDIT_CHAIN_TAMPERED'));

    target.action = origAction;
    assert.equal(verifyAuditChain(rawState).valid, true);
  });

  await t.test('32. Secret & zero-knowledge metadata scrubber redacts AWS keys, Access Keys & IP keys', async () => {
    const scrubbed = scrubSecrets({
      note: 'Leaked AKIAIOSFODNN7EXAMPLE and key WF-ABCD-EFGH-JKLM-NPQR',
      ipAddress: '198.51.100.12',
      userAgent: 'Mozilla/5.0',
    });
    assert.ok(scrubbed.note.includes('[REDACTED_AWS_ACCESS_KEY]'));
    assert.ok(scrubbed.note.includes('[REDACTED_ACCESS_KEY]'));
    assert.equal(scrubbed.ipAddress, '[STRIPPED_ZERO_KNOWLEDGE]');
    assert.equal(scrubbed.userAgent, '[STRIPPED_ZERO_KNOWLEDGE]');
  });

  await t.test('33. Official Zero-Dependency SDK (WhistleForgeClient) works end-to-end', async () => {
    const client = new WhistleForgeClient({ baseUrl, apiKey: ADMIN_KEY });
    const health = await client.getHealth();
    assert.equal(health.status, 'ok');
    const overview = await client.getOverview();
    assert.ok(overview.metrics.totalCases >= 4);
    const certResp = await client.getCertificate(intakeCert.certId);
    const jwks = await client.getJwks();
    assert.equal(verifyCertificateOffline(certResp.certificate, jwks).valid, true);
  });

  await t.test('34. Official Express middlewares enforce 451 legal gate & 401 tampered webhook rejection', async () => {
    const client = new WhistleForgeClient({ baseUrl, apiKey: ADMIN_KEY });
    const mw = requireHotlineComplianceGate({ client });

    let allowed = false;
    await mw({}, { setHeader() {}, end() {} }, () => {
      allowed = true;
    });
    assert.equal(allowed, true);

    // Temporarily force BLOCK via open retaliation incident
    const rawState = server.getStateForTest();
    rawState.retaliationIncidents.push({
      id: 'ret_temp_mw',
      caseId: 'cas_demo_eu',
      caseCode: 'WF-2026-0002',
      actionType: 'demotion',
      status: 'open_escalated',
    });

    let blockedStatus = 0;
    let blockedBody = '';
    await mw(
      {},
      {
        set statusCode(code) {
          blockedStatus = code;
        },
        setHeader() {},
        end(data) {
          blockedBody = data;
        },
      },
      () => {
        assert.fail('Should not call next() when blocked');
      }
    );
    assert.equal(blockedStatus, 451);
    assert.ok(blockedBody.includes('UNAVAILABLE_FOR_LEGAL_REASONS'));
    rawState.retaliationIncidents.pop();

    let webhookRejected = 0;
    whistleForgeWebhookMiddleware({ secret: 'top_secret' })(
      { headers: { 'x-whistleforge-signature': 't=1700000000,v1=deadbeef' }, rawBody: '{}' },
      {
        set statusCode(code) {
          webhookRejected = code;
        },
        setHeader() {},
        end() {},
      },
      () => {
        assert.fail('Should reject invalid webhook signature');
      }
    );
    assert.equal(webhookRejected, 401);
  });

  await t.test('35. Official Async CLI executes status, intake-check, compliance-gate (exit 0 / exit 2) & verify-cert', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'whistleforge.js');

    const statusRun = await execFileAsync(process.execPath, [cliPath, 'status', '--url', baseUrl, '--key', ADMIN_KEY]);
    assert.ok(JSON.parse(statusRun.stdout).product === 'WhistleForge');

    const intakeRun = await execFileAsync(process.execPath, [cliPath, 'intake-check', '--url', baseUrl]);
    assert.equal(JSON.parse(intakeRun.stdout).zeroIpPolicy, true);

    const gateAllow = await execFileAsync(process.execPath, [cliPath, 'compliance-gate', '--url', baseUrl, '--key', ADMIN_KEY]);
    assert.equal(JSON.parse(gateAllow.stdout).decision, 'ALLOW');

    const certRun = await execFileAsync(process.execPath, [
      cliPath,
      'verify-cert',
      '--url',
      baseUrl,
      '--key',
      ADMIN_KEY,
      '--id',
      intakeCert.certId,
    ]);
    assert.equal(JSON.parse(certRun.stdout).valid, true);

    // Force BLOCK and verify exit code 2
    const rawState = server.getStateForTest();
    rawState.retaliationIncidents.push({
      id: 'ret_cli_block',
      caseId: 'cas_demo_eu',
      caseCode: 'WF-2026-0002',
      actionType: 'termination_threat',
      status: 'open_escalated',
    });
    let exitCode = 0;
    try {
      await execFileAsync(process.execPath, [cliPath, 'compliance-gate', '--url', baseUrl, '--key', ADMIN_KEY]);
    } catch (err) {
      exitCode = err.code;
    }
    rawState.retaliationIncidents.pop();
    assert.equal(exitCode, 2);
  });

  await t.test('36. AtomicStore persists state cleanly across server restart', async () => {
    server.persistState();
    const srv2 = createServer({ dataFile });
    await new Promise((resolve) => srv2.listen(0, '127.0.0.1', resolve));
    const port2 = srv2.address().port;
    try {
      const res = await rawHttpRequest(`http://127.0.0.1:${port2}`, 'GET', '/api/cases', {
        headers: { 'X-API-Key': BOARD_KEY },
      });
      assert.equal(res.status, 200);
      assert.ok(res.json.cases.some((c) => c.caseCode === createdCaseCode));
    } finally {
      await new Promise((resolve) => srv2.close(resolve));
    }
  });

  await t.test('37. Strict CSP Hygiene: strict CSP headers, zero inline scripts/handlers/styles/innerHTML', async () => {
    for (const htmlRoute of ['/', '/drop', '/portal']) {
      const res = await rawHttpRequest(baseUrl, 'GET', htmlRoute);
      assert.equal(res.status, 200);
      const csp = res.headers['content-security-policy'] || '';
      assert.ok(csp.includes("script-src 'self'"));
      assert.ok(csp.includes("style-src 'self'"));
      assert.equal(/<script(?![^>]*\bsrc=)/i.test(res.text), false, `Inline script found in ${htmlRoute}`);
      assert.equal(/\son[a-z]+\s*=/i.test(res.text), false, `Inline event handler found in ${htmlRoute}`);
      assert.equal(/\sstyle\s*=/i.test(res.text), false, `Inline style attribute found in ${htmlRoute}`);
    }

    const publicDir = path.join(__dirname, '..', 'public');
    for (const jsFile of ['app.js', 'drop.js', 'portal.js', 'widget.js']) {
      const src = fs.readFileSync(path.join(publicDir, jsFile), 'utf8');
      assert.equal(/\b(?:innerHTML|outerHTML|insertAdjacentHTML)\b/.test(src), false, `Unsafe HTML sink in ${jsFile}`);
    }
  });

  await t.test('38. 100% UI-to-API Route Parity across app.js, drop.js, portal.js, and widget.js', async () => {
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const publicDir = path.join(__dirname, '..', 'public');
    const uiFiles = ['app.js', 'drop.js', 'portal.js', 'widget.js'];
    const apiPathRegex = /['"`](\/api\/[a-zA-Z0-9_./:-]+(?:\$\{[^}]+\}[a-zA-Z0-9_./:-]*)*)/g;

    const checkedPaths = new Set();
    for (const file of uiFiles) {
      const content = fs.readFileSync(path.join(publicDir, file), 'utf8');
      let match;
      while ((match = apiPathRegex.exec(content)) !== null) {
        const rawRoute = match[1].split('?')[0];
        checkedPaths.add(rawRoute);
        const segments = rawRoute.split('/').filter(Boolean);
        // Verify static segments exist in server.js route definitions
        const staticPrefix = `/${segments[0]}/${segments[1]}`;
        assert.ok(
          serverSrc.includes(staticPrefix) || serverSrc.includes(segments[1]),
          `UI route ${rawRoute} in ${file} has no matching handler in src/server.js`
        );
        if (segments.length >= 3 && !segments[2].includes('${')) {
          assert.ok(
            serverSrc.includes(segments[2]),
            `UI route segment '${segments[2]}' from ${rawRoute} in ${file} not found in src/server.js`
          );
        }
        if (segments.length >= 4 && !segments[3].includes('${')) {
          assert.ok(
            serverSrc.includes(segments[3]),
            `UI route segment '${segments[3]}' from ${rawRoute} in ${file} not found in src/server.js`
          );
        }
      }
    }
    assert.ok(checkedPaths.size >= 20, `Expected >= 20 distinct UI API routes checked, got ${checkedPaths.size}`);
  });
});
