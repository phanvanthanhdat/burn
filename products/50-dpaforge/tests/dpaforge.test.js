'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { execFile } = require('node:child_process');

function runCliAsync(args) {
  const cliPath = path.join(__dirname, '..', 'bin', 'dpaforge.js');
  return new Promise((resolve) => {
    execFile(process.execPath, [cliPath, ...args], { encoding: 'utf8' }, (err, stdout, stderr) => {
      resolve({
        exitCode: err ? (typeof err.code === 'number' ? err.code : 1) : 0,
        stdout,
        stderr
      });
    });
  });
}

const { startServer } = require('../src/server');
const {
  DPAForgeClient,
  verifyDpaCertificate,
  verifySubprocessorNoticeCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  requireExecutedDpa,
  dpaForgeWebhookMiddleware
} = require('../sdk');

let ctx;
let baseUrl;
let keys;
let adminClient;
let dpoClient;
let legalClient;
let revopsClient;
let secClient;
let obsClient;
let tmpDir;

test.before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dpaforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');
  ctx = await startServer({
    port: 0,
    host: '127.0.0.1',
    dataFile,
    seed: true,
    allowLocalTestWebhooks: false
  });
  baseUrl = ctx.baseUrl;
  keys = ctx.seedInfo.apiKeys;

  adminClient = new DPAForgeClient({ baseUrl, apiKey: keys.admin });
  dpoClient = new DPAForgeClient({ baseUrl, apiKey: keys.dpo });
  legalClient = new DPAForgeClient({ baseUrl, apiKey: keys.legal_counsel });
  revopsClient = new DPAForgeClient({ baseUrl, apiKey: keys.revops });
  secClient = new DPAForgeClient({ baseUrl, apiKey: keys.security_lead });
  obsClient = new DPAForgeClient({ baseUrl, apiKey: keys.observer });
});

test.after(async () => {
  if (ctx && ctx.server) {
    await new Promise((resolve) => ctx.server.close(resolve));
  }
  if (tmpDir && fs.existsSync(tmpDir)) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('01. Health, JWKS public Ed25519 key & demo workspace seeding', async () => {
  const health = await adminClient.health();
  assert.equal(health.status, 'ok');
  assert.equal(health.product, 'DPAForge');

  const jwks = await adminClient.getJwks();
  assert.equal(jwks.keys.length, 1);
  assert.equal(jwks.keys[0].crv, 'Ed25519');
  assert.equal(jwks.keys[0].alg, 'EdDSA');

  const ws = await adminClient.getWorkspace();
  assert.equal(ws.readiness.metrics.totalAgreements, 4);
  assert.equal(ws.readiness.metrics.executedAgreements, 2);
  assert.equal(ws.readiness.metrics.activeSubprocessorCount, 4);
  assert.equal(ws.readiness.metrics.tomsControlCount, 5);
  assert.equal(ws.auditChain.valid, true);
});

test('02. RBAC role enforcement & unauthorized access rejection', async () => {
  const unauthRes = await fetch(`${baseUrl}/api/v1/workspace`);
  assert.equal(unauthRes.status, 401);

  await assert.rejects(
    () => obsClient.createAgreement({
      customerLegalName: 'Blocked Observer Corp',
      customerContactEmail: 'obs@blocked.example'
    }),
    (err) => err.status === 403 && err.code === 'FORBIDDEN_ROLE'
  );

  await assert.rejects(
    () => revopsClient.rotateJwks(),
    (err) => err.status === 403 && err.code === 'FORBIDDEN_ROLE'
  );
});

test('03. Scoped API key (allowedCustomerSlugs) enforces strict tenant isolation', async () => {
  const created = await adminClient.createApiKey({
    name: 'NordicBank Scoped Key',
    role: 'revops',
    allowedCustomerSlugs: ['nordicbank-eu']
  });
  const scopedClient = new DPAForgeClient({ baseUrl, apiKey: created.rawKey });

  const list = await scopedClient.listAgreements();
  assert.equal(list.agreements.length, 1);
  assert.equal(list.agreements[0].customerSlug, 'nordicbank-eu');

  await assert.rejects(
    () => scopedClient.evaluateDealGate({ customerSlug: 'saigon-commerce-vn' }),
    (err) => err.status === 403 && err.code === 'SCOPE_FORBIDDEN'
  );
});

test('04. Multi-jurisdiction transfer mechanism auto-selection (EU SCC Mod 2/3, UK IDTA, CCPA, VN PDPD)', async () => {
  const { agreements } = await adminClient.listAgreements();
  const nordic = agreements.find((a) => a.customerSlug === 'nordicbank-eu');
  assert.ok(nordic.transferProfile.mechanisms.includes('EU_SCC_2021_MODULE_2_C2P'));
  assert.ok(nordic.transferProfile.mechanisms.includes('UK_IDTA_ADDENDUM_2022'));
  assert.ok(nordic.transferProfile.mechanisms.includes('SWISS_REVFADP_ADDENDUM'));

  const pacific = agreements.find((a) => a.customerSlug === 'pacific-saas-us');
  assert.equal(pacific.customerRole, 'processor');
  assert.ok(pacific.transferProfile.mechanisms.includes('EU_SCC_2021_MODULE_3_P2P'));
  assert.ok(pacific.transferProfile.mechanisms.includes('CCPA_CPRA_SERVICE_PROVIDER_ADDENDUM'));

  const saigon = agreements.find((a) => a.customerSlug === 'saigon-commerce-vn');
  assert.ok(saigon.transferProfile.mechanisms.includes('VN_PDPD_DECREE_13_2023_ADDENDUM'));
  assert.ok(saigon.transferProfile.mechanisms.includes('VN_PDPD_ART_25_CROSS_BORDER_DOSSIER'));
});

test('05. Annexes I-IV auto-assembly, zero-eval template rendering & SHA-256 integrity', async () => {
  const { agreement } = await revopsClient.createAgreement({
    customerLegalName: 'Alpine BioLabs AG',
    customerSlug: 'alpine-biolabs-ch',
    customerContactEmail: 'dpo@alpinebiolabs.example',
    customerRole: 'controller',
    jurisdictions: ['EU', 'CH'],
    annualArrCents: 9500000
  });
  assert.ok(agreement.renderedLegalText.includes('Alpine BioLabs AG'));
  assert.ok(!agreement.renderedLegalText.includes('{{'));
  assert.equal(agreement.annexes.annexII.controls.length, 5);
  assert.equal(agreement.annexes.annexIII.subprocessors.length, 4);
  assert.equal(agreement.annexes.annexSnapshotSha256.length, 64);
  assert.equal(agreement.documentSha256.length, 64);
});

test('06. Clause Playbook Redline Risk Scorer detects CRITICAL & HIGH redline deviations', async () => {
  const { agreement } = await legalClient.createAgreement({
    customerLegalName: 'MegaBank Global PLC',
    customerSlug: 'megabank-global-uk',
    customerContactEmail: 'legal@megabank.example',
    jurisdictions: ['UK', 'EU'],
    deviations: {
      breachNoticeHours: 8,
      liabilityCapMode: 'unlimited',
      deletionSlaDays: 7,
      unrestrictedOnsiteAudit: true,
      includesSpecialCategoryData: true
    }
  });
  assert.equal(agreement.redlineEvaluation.riskTier, 'CRITICAL');
  assert.equal(agreement.redlineEvaluation.riskScore, 100);
  assert.equal(agreement.redlineEvaluation.requiresSoDWaiver, true);
  assert.ok(agreement.redlineEvaluation.findings.some((f) => f.code === 'LIABILITY_UNLIMITED'));
  assert.ok(agreement.redlineEvaluation.findings.some((f) => f.code === 'BREACH_SLA_EXTREME'));
  assert.ok(agreement.redlineEvaluation.findings.some((f) => f.code === 'SPECIAL_CATEGORY_ART9_DATA'));
});

test('07. Standard DPA counter-sign lifecycle issues offline-verifiable Ed25519 DPAC1 certificate', async () => {
  const { agreement } = await revopsClient.createAgreement({
    customerLegalName: 'Berlin DevTools GmbH',
    customerSlug: 'berlin-devtools-de',
    customerContactEmail: 'privacy@berlindev.example',
    jurisdictions: ['EU'],
    annualArrCents: 4800000
  });
  await revopsClient.sendAgreement(agreement.id);
  await revopsClient.recordCustomerSignature(agreement.id, {
    signerName: 'Lukas Weber',
    signerTitle: 'Managing Director',
    signerEmail: 'privacy@berlindev.example'
  });
  const executed = await dpoClient.counterSignAgreement(agreement.id, {
    signerName: 'Elena Lindqvist',
    signerTitle: 'DPO',
    signerEmail: 'dpo@vertexcloud.example'
  });
  assert.equal(executed.agreement.status, 'executed');
  assert.ok(executed.certificate.token);

  const jwks = await adminClient.getJwks();
  const verify = verifyDpaCertificate(executed.certificate.token, jwks);
  assert.equal(verify.valid, true);
  assert.equal(verify.certType, 'DPAC1');
  assert.equal(verify.payload.customerSlug, 'berlin-devtools-de');
  assert.equal(verify.payload.documentSha256, executed.agreement.documentSha256);
});

test('08. High/Critical redline execution hard gate blocks counter-sign without approved SoD waiver', async () => {
  const { agreements } = await adminClient.listAgreements({ customerSlug: 'thames-fintech-uk' });
  const thames = agreements[0];
  assert.equal(thames.status, 'customer_signed');
  assert.equal(thames.redlineEvaluation.requiresSoDWaiver, true);

  await assert.rejects(
    () => dpoClient.counterSignAgreement(thames.id, {}),
    (err) => err.status === 409 && err.code === 'REDLINE_WAIVER_REQUIRED'
  );
});

test('09. Dual-Control SoD Redline Waiver blocks self-approval (409) and unblocks execution upon distinct approval', async () => {
  const { agreements } = await adminClient.listAgreements({ customerSlug: 'thames-fintech-uk' });
  const thames = agreements[0];

  const { waiver } = await legalClient.requestRedlineWaiver({
    agreementId: thames.id,
    requestedBy: 'legal@vertexcloud.example',
    ttlDays: 180,
    justification: 'FCA-regulated Tier-1 fintech deal ($240k ARR); 24/7 SOC paging verified by InfoSec.'
  });
  assert.equal(waiver.status, 'pending_approval');

  // Self-approval MUST fail with 409 SELF_APPROVAL_FORBIDDEN
  await assert.rejects(
    () => legalClient.decideRedlineWaiver(waiver.id, {
      decision: 'approve',
      approverEmail: 'legal@vertexcloud.example'
    }),
    (err) => err.status === 409 && err.code === 'SELF_APPROVAL_FORBIDDEN'
  );

  // Distinct DPO approves -> issues DPAO1 Ed25519 certificate
  const approved = await dpoClient.decideRedlineWaiver(waiver.id, {
    decision: 'approve',
    approverEmail: 'dpo@vertexcloud.example',
    notes: 'Approved under Dual-Control SoD with SOC escalation runbook'
  });
  assert.equal(approved.waiver.status, 'approved');
  const jwks = await adminClient.getJwks();
  const wVerify = verifyWaiverCertificate(approved.certificate.token, jwks);
  assert.equal(wVerify.valid, true);
  assert.equal(wVerify.payload.deviationHash, thames.redlineEvaluation.deviationHash);

  // Counter-sign now succeeds and embeds waiverCertId into DPAC1!
  const executed = await dpoClient.counterSignAgreement(thames.id, {});
  assert.equal(executed.agreement.status, 'executed');
  const dVerify = verifyDpaCertificate(executed.certificate.token, jwks);
  assert.equal(dVerify.valid, true);
  assert.equal(dVerify.payload.waiverCertId, approved.certificate.certId);
});

test('10. Annex II TOMs catalog update computes deterministic tomsHash', async () => {
  const res = await fetch(`${baseUrl}/api/v1/toms`, {
    method: 'PUT',
    headers: {
      Authorization: `Bearer ${keys.security_lead}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({
      controls: [
        { code: 'TOM-01', category: 'Encryption', control: 'TLS 1.3 + AES-256-GCM at rest', standardRef: 'GDPR Art. 32' },
        { code: 'TOM-02', category: 'Access', control: 'Hardware FIDO2 MFA & RBAC', standardRef: 'SOC2 CC6.2' }
      ]
    })
  });
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.tomsCatalog.length, 2);
  assert.equal(body.tomsHash.length, 64);
});

test('11. Subprocessor registration evaluates EU adequacy vs Third-Country TIA requirements', async () => {
  const euSub = await secClient.registerSubprocessor({
    name: 'Hetzner Cloud Germany',
    legalEntity: 'Hetzner Online GmbH',
    country: 'DE',
    purpose: 'EU regional failover compute',
    dpaOnFile: true
  });
  assert.equal(euSub.subprocessor.adequacyStatus, 'ADEQUATE_EU_EEA');
  assert.equal(euSub.subprocessor.tiaCompleted, true);

  const usSub = await secClient.registerSubprocessor({
    name: 'Pinecone Vector US',
    legalEntity: 'Pinecone Systems Inc.',
    country: 'US',
    purpose: 'Vector search index',
    dpaOnFile: true,
    tiaCompleted: false
  });
  assert.equal(usSub.subprocessor.adequacyStatus, 'THIRD_COUNTRY_REQUIRES_SCC_TIA');
  assert.equal(usSub.subprocessor.tiaCompleted, false);
});

test('12. Subprocessor statutory notice rejects windows < 15 days and hashes subscriber ledger', async () => {
  const { subprocessors } = await adminClient.listSubprocessors();
  const hetzner = subprocessors.find((s) => s.slug === 'hetzner-cloud-germany');

  await assert.rejects(
    () => dpoClient.publishSubprocessorNotice(hetzner.id, { noticeWindowDays: 5 }),
    (err) => err.status === 400 && err.code === 'NOTICE_WINDOW_TOO_SHORT'
  );

  const pub = await dpoClient.publishSubprocessorNotice(hetzner.id, {
    noticeWindowDays: 30,
    summary: 'Adding Hetzner Germany as EU-resident failover infrastructure'
  });
  assert.equal(pub.subprocessor.status, 'notice_period');
  assert.equal(pub.notice.subscriberLedgerSha256.length, 64);
  assert.ok(pub.notice.subscriberCount >= 3);
});

test('13. Subprocessor Hard Activation Gate blocks premature activation and open objections (409)', async () => {
  const { subprocessors } = await adminClient.listSubprocessors();
  const snowflake = subprocessors.find((s) => s.slug === 'snowflake-analytics');

  await assert.rejects(
    () => dpoClient.activateSubprocessor(snowflake.id, {}),
    (err) =>
      err.status === 409 &&
      err.code === 'SUBPROCESSOR_NOTICE_GATE_BLOCKED' &&
      err.body.blockers.some((b) => b.code === 'NOTICE_WINDOW_ACTIVE') &&
      err.body.blockers.some((b) => b.code === 'OPEN_CUSTOMER_OBJECTIONS')
  );
});

test('14. Resolving customer objection (DPAO1) + elapsed 30-day window unlocks activation (DPAS1)', async () => {
  const { subprocessors } = await adminClient.listSubprocessors();
  const snowflake = subprocessors.find((s) => s.slug === 'snowflake-analytics');
  const objRes = await fetch(`${baseUrl}/api/v1/objections`, {
    headers: { Authorization: `Bearer ${keys.dpo}` }
  });
  const { objections } = await objRes.json();
  const openObj = objections.find((o) => o.subprocessorId === snowflake.id && o.status === 'open');
  assert.ok(openObj);

  const resolved = await dpoClient.resolveObjection(openObj.id, {
    outcome: 'mitigated_opt_out',
    resolutionNotes: 'NordicBank tenant opted out of Snowflake pipeline via feature flag isolation.'
  });
  assert.equal(resolved.objection.status, 'resolved');
  const jwks = await adminClient.getJwks();
  const objCertCheck = verifyWaiverCertificate(resolved.certificate.token, jwks);
  assert.equal(objCertCheck.valid, true);
  assert.equal(objCertCheck.payload.decisionKind, 'subprocessor_objection_resolution');

  // Evaluate activation 31 days in the future -> PASSES and seals DPAS1
  const futureIso = new Date(Date.now() + 31 * 86400 * 1000).toISOString();
  const activated = await dpoClient.activateSubprocessor(snowflake.id, { evaluateAt: futureIso });
  assert.equal(activated.subprocessor.status, 'active');
  const subCertCheck = verifySubprocessorNoticeCertificate(activated.certificate.token, jwks);
  assert.equal(subCertCheck.valid, true);
  assert.equal(subCertCheck.certType, 'DPAS1');
  assert.equal(subCertCheck.payload.openObjectionsAtActivation, 0);
});

test('15. Emergency DPO/Admin break-glass subprocessor activation requires justification and records flag in DPAS1', async () => {
  const { subprocessors } = await adminClient.listSubprocessors();
  const hetzner = subprocessors.find((s) => s.slug === 'hetzner-cloud-germany');

  await assert.rejects(
    () => dpoClient.activateSubprocessor(hetzner.id, { breakGlass: true }),
    (err) => err.status === 400 && err.code === 'BREAK_GLASS_JUSTIFICATION_REQUIRED'
  );

  const activated = await dpoClient.activateSubprocessor(hetzner.id, {
    breakGlass: true,
    breakGlassJustification: 'Emergency EU failover activation due to primary AZ outage; customer notice already issued.'
  });
  assert.equal(activated.subprocessor.status, 'active');
  const jwks = await adminClient.getJwks();
  const verify = verifySubprocessorNoticeCertificate(activated.certificate.token, jwks);
  assert.equal(verify.valid, true);
  assert.equal(verify.payload.breakGlassOverride, true);
});

test('16. Public Subprocessor JSON feed, public subscription & GDPR Art. 28(2) Markdown bulletin', async () => {
  const pubFeed = await adminClient.getPublicSubprocessors();
  assert.ok(pubFeed.activeSubprocessors.length >= 6);
  assert.equal(pubFeed.defaultNoticeDays, 30);

  const subRes = await fetch(`${baseUrl}/public/subprocessors/subscribe`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      email: 'vendor-watch@enterprise-buyer.example',
      customerSlug: 'enterprise-buyer',
      customerLegalName: 'Enterprise Buyer Inc.'
    })
  });
  assert.equal(subRes.status, 201);

  const noticesRes = await fetch(`${baseUrl}/api/v1/notices`, {
    headers: { Authorization: `Bearer ${keys.admin}` }
  });
  const { notices } = await noticesRes.json();
  const mdRes = await fetch(`${baseUrl}/api/v1/notices/${encodeURIComponent(notices[0].id)}/markdown`, {
    headers: { Authorization: `Bearer ${keys.admin}` }
  });
  assert.equal(mdRes.status, 200);
  const md = await mdRes.text();
  assert.ok(md.includes('GDPR Art. 28(2) Subprocessor Change Notice'));
});

test('17. CRM Deal-Close Compliance Gate evaluates PASS, BLOCKED (409 enforce), missing jurisdictions & open objections', async () => {
  const pass = await revopsClient.evaluateDealGate({
    customerSlug: 'nordicbank-eu',
    requiredJurisdictions: ['EU', 'UK']
  });
  assert.equal(pass.passed, true);
  assert.equal(pass.evaluation.decision, 'PASS');

  await assert.rejects(
    () => revopsClient.evaluateDealGate({
      customerSlug: 'nonexistent-prospect',
      enforce: true
    }),
    (err) => err.status === 409 && err.code === 'DPA_GATE_BLOCKED'
  );

  // Executed Saigon DPA covers VN/SG, so requiring EU must BLOCK
  const missingJur = await revopsClient.evaluateDealGate({
    customerSlug: 'saigon-commerce-vn',
    requiredJurisdictions: ['EU']
  });
  assert.equal(missingJur.passed, false);
  assert.ok(missingJur.evaluation.blockers.some((b) => b.code === 'JURISDICTION_COVERAGE_MISSING'));
});

test('18. Continuous Compliance Radar Sweep deduplicates alerts via cooldown and certifies DPPS1 posture', async () => {
  const sweep1 = await dpoClient.runSweep({ nowMs: Date.now(), cooldownMs: 60000 });
  assert.equal(typeof sweep1.readiness.score, 'number');

  // Immediate second sweep within cooldown emits 0 duplicate events
  const sweep2 = await dpoClient.runSweep({ nowMs: Date.now() + 1000, cooldownMs: 60000 });
  assert.equal(sweep2.events.length, 0);

  const posture = await dpoClient.certifyPosture();
  const jwks = await adminClient.getJwks();
  const verify = verifyPostureCertificate(posture.certificate.token, jwks);
  assert.equal(verify.valid, true);
  assert.equal(verify.certType, 'DPPS1');
  assert.equal(verify.payload.auditChainValid, true);
});

test('19. Zero-downtime dual-key Ed25519 JWKS rotation preserves verification of older certificates', async () => {
  const { agreements } = await adminClient.listAgreements({ customerSlug: 'nordicbank-eu' });
  const oldCertToken = agreements[0].executionCertToken;

  const rotated = await adminClient.rotateJwks();
  assert.equal(rotated.jwks.keys.length, 2);

  // Issue a new posture cert under the new active kid
  const newPosture = await dpoClient.certifyPosture();
  assert.equal(newPosture.certificate.kid, rotated.activeKid);

  const jwks = await adminClient.getJwks();
  assert.equal(verifyDpaCertificate(oldCertToken, jwks).valid, true);
  assert.equal(verifyPostureCertificate(newPosture.certificate.token, jwks).valid, true);

  // Tampered payload MUST fail verification
  const parts = newPosture.certificate.token.split('.');
  const tamperedPayload = Buffer.from(JSON.stringify({ readinessScore: 100, tampered: true })).toString('base64url');
  const tampered = verifyPostureCertificate(`${parts[0]}.${tamperedPayload}.${parts[2]}`, jwks);
  assert.equal(tampered.valid, false);
  assert.equal(tampered.code, 'CERT_SIG_INVALID');
});

test('20. AES-256-GCM AAD-bound Legal Vault encrypts, rotates KEK cleanly, and detects ciphertext/AAD tampering', async () => {
  const stored = await dpoClient.storeVaultDocument({
    title: 'UK IDTA Legal Assessment — ThamesPay',
    docType: 'tia_dossier',
    customerSlug: 'thames-fintech-uk',
    jurisdiction: 'UK',
    content: 'TOP SECRET UK IDTA SUPPLEMENTARY MEASURES ASSESSMENT 2026'
  });
  const origKeyId = stored.document.keyId;

  const rotated = await secClient.rotateVaultKey();
  assert.notEqual(rotated.activeKeyId, origKeyId);
  assert.ok(rotated.rewrappedCount >= 2);

  const decrypted = await dpoClient.decryptVaultDocument(stored.document.id);
  assert.equal(decrypted.document.keyId, rotated.activeKeyId);
  assert.equal(decrypted.content, 'TOP SECRET UK IDTA SUPPLEMENTARY MEASURES ASSESSMENT 2026');

  // Tamper AAD-bound docType in memory -> decrypt MUST fail integrity check
  const rawDoc = ctx.store.state.vaultDocuments.find((d) => d.id === stored.document.id);
  const originalDocType = rawDoc.docType;
  rawDoc.docType = 'audit_evidence';
  await assert.rejects(
    () => dpoClient.decryptVaultDocument(stored.document.id),
    (err) => err.status === 500 && err.code === 'VAULT_INTEGRITY_FAILED'
  );
  rawDoc.docType = originalDocType;
});

test('21. Zero-Leakage PIN-Gated Customer Privacy Portal enforces scrypt PIN and tenant scoping', async () => {
  const { token, pin } = ctx.seedInfo.demoPortal;

  const lockedRes = await fetch(`${baseUrl}/api/v1/portal/${encodeURIComponent(token)}`);
  assert.equal(lockedRes.status, 200);
  const lockedBody = await lockedRes.json();
  assert.equal(lockedBody.locked, true);
  assert.equal(lockedBody.agreement, undefined);

  const wrongPinRes = await fetch(`${baseUrl}/api/v1/portal/${encodeURIComponent(token)}/unlock`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ pin: '000000' })
  });
  assert.equal(wrongPinRes.status, 403);

  const okRes = await fetch(`${baseUrl}/api/v1/portal/${encodeURIComponent(token)}/unlock`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ pin })
  });
  assert.equal(okRes.status, 200);
  const unlocked = await okRes.json();
  assert.equal(unlocked.locked, false);
  assert.equal(unlocked.agreement.customerSlug, 'pacific-saas-us');
  // Zero leakage: no other customers appear in portal response
  assert.ok(!JSON.stringify(unlocked).includes('nordicbank-eu'));
});

test('22. Customer Portal counter-sign, subprocessor objection filing & printable A4 DPA download', async () => {
  const { token, pin } = ctx.seedInfo.demoPortal;

  const signRes = await fetch(`${baseUrl}/api/v1/portal/${encodeURIComponent(token)}/sign`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      pin,
      signerName: 'Claire Bennett',
      signerTitle: 'VP Privacy',
      signerEmail: 'privacy@pacificsaas.example'
    })
  });
  assert.equal(signRes.status, 200);
  const signedBody = await signRes.json();
  assert.equal(signedBody.signed, true);
  assert.equal(signedBody.agreement.status, 'customer_signed');

  const { subprocessors } = await adminClient.listSubprocessors();
  const anthropic = subprocessors.find((s) => s.slug === 'anthropic-inference');
  const objRes = await fetch(`${baseUrl}/api/v1/portal/${encodeURIComponent(token)}/objections`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      pin,
      subprocessorId: anthropic.id,
      reason: 'Customer policy prohibits third-party LLM inference without completed Schrems II TIA.'
    })
  });
  assert.equal(objRes.status, 201);

  const a4Res = await fetch(`${baseUrl}/api/v1/portal/${encodeURIComponent(token)}/dpa.html?pin=${pin}`);
  assert.equal(a4Res.status, 200);
  const html = await a4Res.text();
  assert.ok(html.includes('PacificCloud SaaS Corp'));
  assert.ok(html.includes('Annex IV'));
});

test('23. Instant Portal JTI Revocation immediately invalidates previously valid token (401)', async () => {
  const created = await revopsClient.createPortal({
    customerSlug: 'nordicbank-eu',
    pin: '777888',
    ttlDays: 7
  });
  const before = await fetch(`${baseUrl}/api/v1/portal/${encodeURIComponent(created.portal.token)}`);
  assert.equal(before.status, 200);

  await dpoClient.revokePortal(created.portal.jti);

  const after = await fetch(`${baseUrl}/api/v1/portal/${encodeURIComponent(created.portal.token)}`);
  assert.equal(after.status, 401);
  const errBody = await after.json();
  assert.equal(errBody.code, 'TOKEN_REVOKED');
});

test('24. 1-Line Shadow-DOM Widget JS & public widget-data CORS payload', async () => {
  const jsRes = await fetch(`${baseUrl}/widget.js`);
  assert.equal(jsRes.status, 200);
  assert.equal(jsRes.headers.get('access-control-allow-origin'), '*');
  const js = await jsRes.text();
  assert.ok(js.includes('attachShadow'));

  const dataRes = await fetch(`${baseUrl}/public/widget-data`);
  assert.equal(dataRes.status, 200);
  const data = await dataRes.json();
  assert.equal(data.auditChainVerified, true);
  assert.ok(Array.isArray(data.frameworks));
});

test('25. SSRF Hardening blocks private IPs, metadata, IPv4-mapped IPv6 hex, numeric IPs & credentials', async () => {
  const vectors = [
    ['http://127.0.0.1:9999/hook', 'SSRF_PRIVATE_HOST_BLOCKED'],
    ['http://10.0.0.5/hook', 'SSRF_PRIVATE_HOST_BLOCKED'],
    ['http://169.254.169.254/latest/meta-data/', 'SSRF_METADATA_BLOCKED'],
    ['http://metadata.google.internal/computeMetadata/v1/', 'SSRF_METADATA_BLOCKED'],
    ['http://[::ffff:169.254.169.254]/latest/meta-data/', 'SSRF_METADATA_BLOCKED'],
    ['http://[::ffff:127.0.0.1]/hook', 'SSRF_PRIVATE_HOST_BLOCKED'],
    ['http://2130706433/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
    ['http://0x7f000001/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
    ['https://user:pass@hooks.example.com/hook', 'SSRF_CREDENTIALS_BLOCKED'],
    ['file:///etc/passwd', 'SSRF_PROTOCOL_BLOCKED']
  ];

  for (const [url, expectedCode] of vectors) {
    await assert.rejects(
      () => adminClient.registerWebhook({ name: 'Bad Hook', url }),
      (err) => err.status === 400 && err.code === expectedCode,
      `Expected ${url} to fail with ${expectedCode}`
    );
  }
});

test('26. Dual-Secret HMAC-SHA256 Webhook delivery, secret rotation & dpaForgeWebhookMiddleware verification', async () => {
  const received = [];
  const receiver = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({
        headers: req.headers,
        rawBody: Buffer.concat(chunks).toString('utf8')
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
  });
  await new Promise((r) => receiver.listen(0, '127.0.0.1', r));
  const receiverPort = receiver.address().port;

  // Spin up an isolated server with allowLocalTestWebhooks: true for local receiver test
  const localSrv = await startServer({
    port: 0,
    host: '127.0.0.1',
    dataFile: null,
    seed: true,
    allowLocalTestWebhooks: true
  });
  const localAdmin = new DPAForgeClient({ baseUrl: localSrv.baseUrl, apiKey: localSrv.seedInfo.apiKeys.admin });

  try {
    const reg = await localAdmin.registerWebhook({
      name: 'Local Test Receiver',
      url: `http://127.0.0.1:${receiverPort}/hook`,
      events: ['*']
    });
    const oldSecret = reg.webhook.primarySecret;

    const rot = await localAdmin.rotateWebhookSecret(reg.webhook.id, { overlapHours: 24 });
    const newSecret = rot.webhook.primarySecret;
    assert.notEqual(newSecret, oldSecret);

    const testOut = await localAdmin.testWebhook(reg.webhook.id);
    assert.equal(testOut.delivery.status, 'delivered');
    assert.equal(testOut.delivery.dualSecretSigned, true);
    assert.equal(received.length, 1);

    // Middleware passes with oldSecret (during overlap) AND with newSecret
    for (const secretCandidate of [oldSecret, newSecret]) {
      let nextCalled = false;
      const mw = dpaForgeWebhookMiddleware({ secret: secretCandidate });
      mw(
        { headers: received[0].headers, rawBody: received[0].rawBody },
        { status: () => ({ json: () => {} }) },
        () => { nextCalled = true; }
      );
      assert.equal(nextCalled, true);
    }

    // Tampered body MUST fail with 401
    let rejectedStatus = null;
    const mwBad = dpaForgeWebhookMiddleware({ secret: newSecret });
    mwBad(
      { headers: received[0].headers, rawBody: received[0].rawBody + ' ' },
      { status: (s) => ({ json: () => { rejectedStatus = s; } }) },
      () => {}
    );
    assert.equal(rejectedStatus, 401);
  } finally {
    await new Promise((r) => localSrv.server.close(r));
    await new Promise((r) => receiver.close(r));
  }
});

test('27. Formula-Safe UTF-8 BOM CSV exports verify raw wire bytes [0xEF,0xBB,0xBF], SDK BOM preservation & formula neutralization', async () => {
  await revopsClient.createAgreement({
    customerLegalName: '=HYPERLINK("http://evil.example","Click")',
    customerSlug: 'formula-injection-co',
    customerContactEmail: 'sec@formula.example',
    jurisdictions: ['EU']
  });

  // Raw HTTP wire bytes check
  const rawRes = await fetch(`${baseUrl}/api/v1/exports/agreements.csv`, {
    headers: { Authorization: `Bearer ${keys.admin}` }
  });
  const wireBuf = Buffer.from(await rawRes.arrayBuffer());
  assert.deepEqual([...wireBuf.subarray(0, 3)], [0xef, 0xbb, 0xbf]);

  // SDK string BOM preservation check
  const sdkCsv = await adminClient.exportCsv('agreements');
  assert.equal(sdkCsv.charCodeAt(0), 0xfeff);
  assert.ok(sdkCsv.includes(`"'=HYPERLINK`));

  for (const kind of ['subprocessors', 'objections', 'audit']) {
    const c = await adminClient.exportCsv(kind);
    assert.equal(c.charCodeAt(0), 0xfeff);
  }
});

test('28. Printable A4 Legal DPA HTML & Executive Compliance Pack A4 HTML escape XSS & render DPAC1 seal', async () => {
  const { agreements } = await adminClient.listAgreements({ customerSlug: 'nordicbank-eu' });
  const a4 = await adminClient.getAgreementA4Html(agreements[0].id);
  assert.ok(a4.includes('DATA PROCESSING AGREEMENT'));
  assert.ok(a4.includes('ED25519 CRYPTOGRAPHIC EXECUTION SEAL (DPAC1)'));
  assert.ok(a4.includes(agreements[0].executionCertId));

  const packRes = await fetch(`${baseUrl}/api/v1/exports/compliance-pack.html`, {
    headers: { Authorization: `Bearer ${keys.admin}` }
  });
  assert.equal(packRes.status, 200);
  const packHtml = await packRes.text();
  assert.ok(packHtml.includes('EXECUTIVE DPA, SUBPROCESSOR & CROSS-BORDER COMPLIANCE PACK'));
  assert.ok(packHtml.includes('VERIFIED'));
});

test('29. Tamper-Evident SHA-256 Audit Chain passes intact and detects mutation immediately', async () => {
  const ok = await adminClient.verifyAuditChain();
  assert.equal(ok.valid, true);
  assert.ok(ok.total >= 15);

  const originalAction = ctx.store.state.auditLog[2].action;
  ctx.store.state.auditLog[2].action = 'tampered.action';
  const broken = await adminClient.verifyAuditChain();
  assert.equal(broken.valid, false);
  assert.equal(broken.reason, 'HASH_TAMPERED');
  ctx.store.state.auditLog[2].action = originalAction;

  const restored = await adminClient.verifyAuditChain();
  assert.equal(restored.valid, true);
});

test('30. Prototype pollution keys and malformed JSON payloads are safely rejected/sanitized', async () => {
  const badJson = await fetch(`${baseUrl}/api/v1/agreements`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${keys.admin}`,
      'Content-Type': 'application/json'
    },
    body: '{"broken":'
  });
  assert.equal(badJson.status, 400);

  const protoRes = await fetch(`${baseUrl}/api/v1/subprocessors`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${keys.admin}`,
      'Content-Type': 'application/json'
    },
    body: '{"name":"Safe Vendor","country":"DE","purpose":"Testing","__proto__":{"polluted":true}}'
  });
  assert.equal(protoRes.status, 201);
  assert.equal(({}).polluted, undefined);
});

test('31. Live SSE Event Stream broadcasts real-time DPA events', async () => {
  const controller = new AbortController();
  const sseRes = await fetch(`${baseUrl}/api/v1/events/stream?api_key=${encodeURIComponent(keys.admin)}`, {
    signal: controller.signal
  });
  assert.equal(sseRes.status, 200);
  const reader = sseRes.body.getReader();
  const decoder = new TextDecoder();

  let buffer = '';
  const firstChunk = await reader.read();
  buffer += decoder.decode(firstChunk.value, { stream: true });
  assert.ok(buffer.includes('event: connected'));

  // Trigger a sweep to emit an SSE broadcast
  await dpoClient.runSweep({ nowMs: Date.now() + 999999, cooldownMs: 1 });
  const secondChunk = await reader.read();
  buffer += decoder.decode(secondChunk.value, { stream: true });
  assert.ok(buffer.includes('event: sweep.completed'));

  controller.abort();
});

test('32. Express requireExecutedDpa middleware passes executed tenant and blocks non-compliant tenant with HTTP 451', async () => {
  const mw = requireExecutedDpa(revopsClient, { requiredJurisdictions: ['EU'] });

  let passedNext = false;
  const okReq = { headers: { 'x-customer-slug': 'nordicbank-eu' } };
  await mw(okReq, { status: () => ({ json: () => {} }) }, () => { passedNext = true; });
  assert.equal(passedNext, true);
  assert.equal(okReq.dpaCompliance.decision, 'PASS');

  let blockedStatus = null;
  let blockedBody = null;
  await mw(
    { headers: { 'x-customer-slug': 'pacific-saas-us' } },
    {
      status: (s) => ({
        json: (b) => {
          blockedStatus = s;
          blockedBody = b;
        }
      })
    },
    () => {}
  );
  assert.equal(blockedStatus, 451);
  assert.equal(blockedBody.code, 'DPA_COMPLIANCE_BLOCKED');
});

test('33. Official Async CLI (bin/dpaforge.js) enforces exit 0 / exit 2 for deal-gate, subprocessor-gate & verify-cert', async () => {
  const statusRes = await runCliAsync(['status', '--url', baseUrl, '--key', keys.admin]);
  assert.equal(statusRes.exitCode, 0);
  assert.equal(JSON.parse(statusRes.stdout).auditChainValid, true);

  const passRes = await runCliAsync([
    'deal-gate',
    '--url', baseUrl,
    '--key', keys.revops,
    '--customer', 'nordicbank-eu',
    '--jurisdictions', 'EU,UK'
  ]);
  assert.equal(passRes.exitCode, 0);
  assert.equal(JSON.parse(passRes.stdout).passed, true);

  const blockedRes = await runCliAsync([
    'deal-gate',
    '--url', baseUrl,
    '--key', keys.revops,
    '--customer', 'pacific-saas-us'
  ]);
  assert.equal(blockedRes.exitCode, 2);
  assert.equal(JSON.parse(blockedRes.stdout).passed, false);

  const { subprocessors } = await adminClient.listSubprocessors();
  const anthropic = subprocessors.find((s) => s.slug === 'anthropic-inference');
  const subGateRes = await runCliAsync([
    'subprocessor-gate',
    '--url', baseUrl,
    '--key', keys.dpo,
    '--id', anthropic.id
  ]);
  assert.equal(subGateRes.exitCode, 2);
  assert.equal(JSON.parse(subGateRes.stdout).ready, false);

  // Offline verify-cert via JWKS URL
  const { agreements } = await adminClient.listAgreements({ customerSlug: 'nordicbank-eu' });
  const verifyRes = await runCliAsync([
    'verify-cert',
    '--url', baseUrl,
    '--token', agreements[0].executionCertToken,
    '--type', 'DPAC1'
  ]);
  assert.equal(verifyRes.exitCode, 0);
  assert.equal(JSON.parse(verifyRes.stdout).valid, true);
});

test('34. Strict CSP hygiene (zero inline scripts/handlers/styles) & UI-to-API route parity', async () => {
  const htmlFiles = ['index.html', 'portal.html'];
  for (const file of htmlFiles) {
    const content = fs.readFileSync(path.join(__dirname, '..', 'public', file), 'utf8');
    assert.ok(!/<script[^>]*>[\s\S]+?<\/script>/i.test(content), `${file} must have zero inline <script> blocks`);
    assert.ok(!/\son[a-z]+\s*=/i.test(content), `${file} must have zero inline event handlers`);
    assert.ok(!/\sstyle\s*=/i.test(content), `${file} must have zero inline style attributes`);
  }

  // Verify HTTP CSP header on /
  const rootRes = await fetch(`${baseUrl}/`);
  assert.equal(rootRes.status, 200);
  const csp = rootRes.headers.get('content-security-policy') || '';
  assert.ok(csp.includes("script-src 'self'"));
  assert.ok(csp.includes("style-src 'self'"));
  assert.equal(rootRes.headers.get('x-frame-options'), 'DENY');
  assert.equal(rootRes.headers.get('x-content-type-options'), 'nosniff');

  // Verify zero innerHTML or inline style attribute usage in UI scripts
  const appJs = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
  const portalJs = fs.readFileSync(path.join(__dirname, '..', 'public', 'portal.js'), 'utf8');
  const indexHtml = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
  assert.ok(!appJs.includes('innerHTML'), 'public/app.js must not use innerHTML');
  assert.ok(!portalJs.includes('innerHTML'), 'public/portal.js must not use innerHTML');

  // Verify every API path wired in UI (index.html + app.js) exists in src/server.js
  const uiBundle = `${indexHtml}\n${appJs}`;
  const serverJs = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
  const staticRoutes = [
    '/api/v1/workspace',
    '/api/v1/toms',
    '/api/v1/agreements',
    '/api/v1/subprocessors',
    '/api/v1/objections',
    '/api/v1/waivers',
    '/api/v1/gates/evaluate',
    '/api/v1/radar/sweep',
    '/api/v1/posture/certify',
    '/api/v1/vault',
    '/api/v1/vault/rotate-key',
    '/api/v1/portals',
    '/api/v1/webhooks',
    '/api/v1/certificates',
    '/api/v1/jwks/rotate',
    '/api/v1/audit',
    '/api/v1/audit/verify',
    '/api/v1/events/stream',
    '/api/v1/exports/agreements.csv',
    '/api/v1/exports/subprocessors.csv',
    '/api/v1/exports/objections-waivers.csv',
    '/api/v1/exports/audit.csv',
    '/api/v1/exports/compliance-pack.html'
  ];
  for (const r of staticRoutes) {
    assert.ok(uiBundle.includes(r), `UI (index.html/app.js) should wire ${r}`);
    assert.ok(serverJs.includes(r), `src/server.js must implement ${r}`);
  }
});
