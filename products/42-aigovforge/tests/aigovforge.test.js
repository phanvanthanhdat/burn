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

const { createServer, DEFAULT_KEYS, STRICT_CSP } = require('../src/server');
const {
  AIGovForgeClient,
  verifyConformityCertificate,
  verifyFriaCertificate,
  verifyRedTeamCertificate,
  verifyShadowAiCertificate,
  verifyPostureCertificate,
  verifyWebhookSignature,
  requireAiDeployGate,
  aiGovForgeWebhookMiddleware
} = require('../sdk/index');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const CLI_PATH = path.join(__dirname, '..', 'bin', 'aigovforge.js');

async function startTestServer(options = {}) {
  const app = createServer({
    dataFile: options.dataFile !== undefined ? options.dataFile : null,
    seed: options.seed !== false,
    allowLoopbackWebhooks: Boolean(options.allowLoopbackWebhooks)
  });
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const { port } = app.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  return { app, baseUrl };
}

test('AIGovForge — 30-Test Comprehensive EU AI Act & ISO/IEC 42001 Verification Suite', async (t) => {
  const { app, baseUrl } = await startTestServer({ allowLoopbackWebhooks: false });
  const adminClient = new AIGovForgeClient({ baseUrl, apiKey: DEFAULT_KEYS.admin, actorEmail: 'admin@acme-ai.example' });
  const officerClient = new AIGovForgeClient({ baseUrl, apiKey: DEFAULT_KEYS.ai_officer, actorEmail: 'ai-officer@acme-ai.example' });
  const mlClient = new AIGovForgeClient({ baseUrl, apiKey: DEFAULT_KEYS.ml_lead, actorEmail: 'ml-lead@acme-ai.example' });
  const auditorClient = new AIGovForgeClient({ baseUrl, apiKey: DEFAULT_KEYS.auditor, actorEmail: 'auditor@acme-ai.example' });
  const observerClient = new AIGovForgeClient({ baseUrl, apiKey: DEFAULT_KEYS.observer, actorEmail: 'observer@acme-ai.example' });

  t.after(async () => {
    await app.close();
  });

  await t.test('01. Health, Public Summary & Strict CSP Hygiene (Zero Inline Scripts/Handlers/Styles)', async () => {
    const health = await adminClient.health();
    assert.equal(health.status, 'ok');
    assert.equal(health.service, 'aigovforge');

    const htmlRes = await fetch(`${baseUrl}/`);
    assert.equal(htmlRes.status, 200);
    assert.equal(htmlRes.headers.get('content-security-policy'), STRICT_CSP);
    assert.equal(htmlRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(htmlRes.headers.get('x-frame-options'), 'DENY');

    for (const file of ['index.html', 'portal.html']) {
      const content = fs.readFileSync(path.join(PUBLIC_DIR, file), 'utf8');
      assert.equal(/\son[a-z]+\s*=/i.test(content), false, `${file} must have zero inline event handlers`);
      assert.equal(/\sstyle\s*=/i.test(content), false, `${file} must have zero inline style attributes`);
      assert.equal(/<script(?![^>]*\bsrc=)/i.test(content), false, `${file} must have zero inline script blocks`);
    }

    const pubRes = await fetch(`${baseUrl}/api/public/summary`);
    assert.equal(pubRes.status, 200);
    const pub = await pubRes.json();
    assert.equal(typeof pub.readinessScore, 'number');
    assert.ok(pub.publishedSystemsCount >= 2);
  });

  await t.test('02. RBAC & Authentication Enforcement Across Roles', async () => {
    const unauth = await fetch(`${baseUrl}/api/systems`);
    assert.equal(unauth.status, 401);

    await assert.rejects(() => observerClient.registerSystem({ name: 'Unauthorized Model' }), (err) => err.status === 403);
    await assert.rejects(() => mlClient.issueConformity('ais_hr_screener', {}), (err) => err.status === 403);
    await assert.rejects(() => officerClient.rotateEd25519Key(), (err) => err.status === 403);

    const newKeyRes = await adminClient.createApiKey({ role: 'observer', label: 'Temp Observer' });
    assert.ok(newKeyRes.apiKey.startsWith('ag_obs_'));
    const tempClient = new AIGovForgeClient({ baseUrl, apiKey: newKeyRes.apiKey });
    const summary = await tempClient.getSummary();
    assert.equal(summary.role, 'observer');
  });

  await t.test('03. Deterministic EU AI Act Art. 5 Prohibited Practice Classification', async () => {
    const res = await mlClient.classify({
      prohibitedPractices: ['social_scoring', 'emotion_recognition_workplace_edu'],
      processesPersonalData: true
    });
    assert.equal(res.riskTier, 'PROHIBITED');
    assert.equal(res.riskScore, 100);
    assert.equal(res.deployBlockedByLaw, true);
    assert.ok(res.matchedRules.some((r) => r.ref.includes('Art. 5')));
  });

  await t.test('04. Annex III High-Risk Classification & Art. 6(3) Profiling Non-Derogation Invariant', async () => {
    // Valid Art. 6(3) derogation when NOT profiling natural persons
    const derogated = await mlClient.classify({
      annexIIIDomains: ['employment_hr'],
      article6DerogationClaimed: true,
      profilesNaturalPersons: false
    });
    assert.equal(derogated.riskTier, 'LIMITED_RISK');
    assert.equal(derogated.derogationValid, true);

    // Invalid Art. 6(3) derogation when profiling natural persons -> MUST remain HIGH_RISK
    const profilingBlocked = await mlClient.classify({
      annexIIIDomains: ['employment_hr'],
      article6DerogationClaimed: true,
      profilesNaturalPersons: true
    });
    assert.equal(profilingBlocked.riskTier, 'HIGH_RISK');
    assert.equal(profilingBlocked.derogationValid, false);
    assert.equal(profilingBlocked.requiresFria, true);
    assert.equal(profilingBlocked.requiresConformity, true);
  });

  await t.test('05. GPAI Systemic Risk (>= 10^25 FLOPs) & Art. 50 Limited-Risk Transparency Classification', async () => {
    const gpai = await mlClient.classify({ gpaiTrainingFlopsExp: 25.5 });
    assert.equal(gpai.riskTier, 'HIGH_RISK');
    assert.equal(gpai.gpaiSystemicRisk, true);
    assert.equal(gpai.requiresRedTeamPass, true);

    const chatbot = await mlClient.classify({ transparencyTriggers: ['chatbot_interaction'] });
    assert.equal(chatbot.riskTier, 'LIMITED_RISK');
    assert.equal(chatbot.requiresArt50Notice, true);
    assert.equal(chatbot.requiresFria, false);
  });

  await t.test('06. AI System Registration, Update & Dynamic Re-Classification Escalation', async () => {
    const { system } = await mlClient.registerSystem({
      name: 'Smart Docs Summarizer',
      ownerEmail: 'ml-lead@acme-ai.example',
      provider: 'Internal',
      baseModel: 'Mistral-7B',
      modelVersion: '1.0.0',
      publishInPortal: true
    });
    assert.equal(system.classification.riskTier, 'MINIMAL_RISK');
    assert.equal(system.status, 'APPROVED');

    // Escalate to Art. 5 prohibited -> auto-blocked & hidden from buyer portal
    const { system: escalated } = await mlClient.updateSystem(system.id, {
      prohibitedPractices: ['subliminal_manipulation']
    });
    assert.equal(escalated.classification.riskTier, 'PROHIBITED');
    assert.equal(escalated.status, 'PROHIBITED_BLOCKED');
    assert.equal(escalated.publishInPortal, false);
  });

  let newHighRiskId;
  let newFriaId;

  await t.test('07. Register High-Risk AI System & Submit Art. 27 FRIA with Residual Risk Scoring', async () => {
    const { system } = await mlClient.registerSystem({
      name: 'MedTriage Emergency Priority Assistant',
      ownerTeam: 'Clinical AI',
      ownerEmail: 'ml-lead@acme-ai.example',
      provider: 'Vertex AI',
      baseModel: 'MedLM-Large',
      modelVersion: '3.1.0',
      annexIIIDomains: ['essential_services_credit_insurance'],
      processesPersonalData: true,
      processesSpecialCategoryData: true,
      affectsVulnerableGroups: true,
      publishInPortal: true,
      transparencyNotice: 'AI assists triage nurses; final patient priority is determined exclusively by licensed clinicians.',
      annexIV: {
        intendedPurpose: 'Clinical triage decision support for hospital intake nurses.',
        architectureSummary: 'Calibrated risk classifier with explainable clinical feature weights.',
        dataGovernance: 'De-identified EU hospital intake registry audited for demographic equity.',
        humanOversight: 'Mandatory licensed nurse confirmation with instant override.',
        accuracyMetrics: 'AUROC 0.94 across all age cohorts.',
        knownLimitations: 'Adult triage only; pediatric cases routed directly to human clinicians.',
        cybersecurityMeasures: 'Zero-trust mTLS, PII scrubbing, Ed25519 release signing.'
      }
    });
    newHighRiskId = system.id;
    assert.equal(system.classification.riskTier, 'HIGH_RISK');
    assert.equal(system.status, 'DRAFT');

    const { fria } = await mlClient.createFria({
      systemId: newHighRiskId,
      preparedBy: 'ml-lead@acme-ai.example',
      affectedGroups: 'EU emergency department patients',
      dimensions: {
        nonDiscrimination: 4,
        privacyDataProtection: 5,
        freedomOfExpression: 1,
        workerAndSocialRights: 2,
        safetyAndWellbeing: 5,
        vulnerableGroupProtection: 5
      },
      mitigations: ['Mandatory nurse confirmation', 'Pediatric hard exclusion', 'Weekly calibration drift checks']
    });
    newFriaId = fria.id;
    assert.ok(fria.residualRightsScore < fria.inherentRightsScore);
    assert.equal(fria.status, 'PENDING_APPROVAL');
  });

  await t.test('08. Strict Segregation of Duties on FRIA Approval (409 Self-Approval Blocked -> Independent AIFR1 Issued)', async () => {
    // Attempt self-approval by passing preparer's identity -> MUST return 409 SELF_APPROVAL_FORBIDDEN
    await assert.rejects(
      () => officerClient.approveFria(newFriaId, { decision: 'APPROVED', approver: 'ml-lead@acme-ai.example' }),
      (err) => err.status === 409 && err.code === 'SELF_APPROVAL_FORBIDDEN'
    );

    const { fria } = await officerClient.approveFria(newFriaId, {
      decision: 'APPROVED',
      approver: 'ai-officer@acme-ai.example',
      notes: 'Verified clinical oversight controls.'
    });
    assert.equal(fria.status, 'APPROVED');
    assert.ok(fria.certificate);

    const jwks = await officerClient.getJwks();
    const offline = verifyFriaCertificate(fria.certificate, jwks);
    assert.equal(offline.valid, true);
    assert.equal(offline.typ, 'AIFR1');
    assert.equal(offline.payload.systemId, newHighRiskId);
  });

  let passingEvidenceId;

  await t.test('09. AES-256-GCM Red-Team Evidence Vault & Deterministic Threshold Evaluation (FAIL then PASS -> AIRT1)', async () => {
    const failed = await mlClient.recordEvidence(newHighRiskId, {
      category: 'RED_TEAM_EVAL',
      title: 'Pre-Fix Adversarial Prompt Suite',
      content: '{"rawAttacks":["jailbreak_01_succeeded","pii_echo"]}',
      metrics: { jailbreakResistancePct: 82, hallucinationRatePct: 9.5, biasDisparityPct: 7.2, piiLeakageCount: 2 }
    });
    assert.equal(failed.evidence.evaluation.passed, false);
    assert.ok(failed.evidence.evaluation.failures.length >= 4);

    const passed = await mlClient.recordEvidence(newHighRiskId, {
      category: 'RED_TEAM_EVAL',
      title: 'Hardened Red-Team & Fairness Verification',
      content: '{"suite":"Clinical-RedTeam-v3","total":400,"jailbreaksBlocked":396,"piiLeaks":0}',
      metrics: { jailbreakResistancePct: 99.0, hallucinationRatePct: 1.2, biasDisparityPct: 1.4, piiLeakageCount: 0, totalTestCases: 400 }
    });
    passingEvidenceId = passed.evidence.id;
    assert.equal(passed.evidence.evaluation.passed, true);
    assert.ok(passed.evidence.evaluation.overallSafetyScore >= 95);

    const jwks = await mlClient.getJwks();
    const check = verifyRedTeamCertificate(passed.evidence.certificate, jwks);
    assert.equal(check.valid, true);
    assert.equal(check.typ, 'AIRT1');
  });

  await t.test('10. Evidence Vault Decryption, Custody Trail & Tamper Detection', async () => {
    const dec = await auditorClient.decryptEvidence(passingEvidenceId, 'iso42001_audit');
    assert.equal(dec.evidence.integrityVerified, true);
    assert.ok(dec.evidence.content.includes('Clinical-RedTeam-v3'));
    assert.ok(dec.evidence.custodyLog.length >= 2);

    // Observer cannot decrypt sensitive vault transcripts
    await assert.rejects(() => observerClient.decryptEvidence(passingEvidenceId), (err) => err.status === 403);

    // Simulate ciphertext tampering in backing state -> AES-GCM auth tag verification MUST fail (409)
    const rawRec = app.state.evidenceVault.find((e) => e.id === passingEvidenceId);
    const originalCipher = rawRec.encrypted.ciphertextB64;
    rawRec.encrypted.ciphertextB64 = Buffer.from('tampered_ciphertext_payload').toString('base64');
    await assert.rejects(
      () => auditorClient.decryptEvidence(passingEvidenceId, 'tamper_test'),
      (err) => err.status === 409 && err.code === 'VAULT_TAMPER_OR_KEY_ERROR'
    );
    rawRec.encrypted.ciphertextB64 = originalCipher;
  });

  await t.test('11. Zero-Downtime Vault KEK Rotation Re-Wraps All Encrypted Records', async () => {
    const beforeKid = app.state.keys.vault[0].kid;
    const rot = await adminClient.rotateVaultKey();
    assert.notEqual(rot.activeKid, beforeKid);
    assert.ok(rot.rewrappedCount >= 3);

    const decAfter = await auditorClient.decryptEvidence(passingEvidenceId, 'post_rotation_check');
    assert.equal(decAfter.evidence.vaultKid, rot.activeKid);
    assert.equal(decAfter.evidence.integrityVerified, true);
    assert.ok(decAfter.evidence.content.includes('Clinical-RedTeam-v3'));
  });

  await t.test('12. Annex V Conformity Declaration Prerequisites, Prohibition & SoD Guards', async () => {
    // Uncertified High-Risk system missing Red-Team & approved FRIA -> 422
    await assert.rejects(
      () => officerClient.issueConformity('ais_credit_risk', { approver: 'ai-officer@acme-ai.example' }),
      (err) => err.status === 422 && err.code === 'CONFORMITY_PREREQUISITES_FAILED'
    );

    // Prohibited system -> 403 PROHIBITED_SYSTEM
    await assert.rejects(
      () => officerClient.issueConformity('ais_workplace_emotion', { approver: 'ai-officer@acme-ai.example' }),
      (err) => err.status === 403 && err.code === 'PROHIBITED_SYSTEM'
    );

    // Self-approval attempt on ready system -> 409 SELF_APPROVAL_FORBIDDEN
    await assert.rejects(
      () => officerClient.issueConformity(newHighRiskId, { approver: 'ml-lead@acme-ai.example' }),
      (err) => err.status === 409 && err.code === 'SELF_APPROVAL_FORBIDDEN'
    );
  });

  let issuedConformityCert;

  await t.test('13. Full High-Risk Conformity Declaration (AIGF1) Issuance & Offline Verification', async () => {
    const res = await officerClient.issueConformity(newHighRiskId, {
      approver: 'ai-officer@acme-ai.example',
      notes: 'EU AI Act Annex V conformity verified.'
    });
    assert.equal(res.status, 'APPROVED');
    assert.ok(res.euDatabaseId.startsWith('EU-AI-'));
    assert.ok(res.conformity.certificate);
    issuedConformityCert = res.conformity.certificate;

    const jwks = await officerClient.getJwks();
    const check = verifyConformityCertificate(issuedConformityCert, jwks);
    assert.equal(check.valid, true);
    assert.equal(check.typ, 'AIGF1');
    assert.equal(check.payload.systemId, newHighRiskId);
  });

  await t.test('14. Shadow-AI Discovery, Policy Block on Customer-PII Training & AISA1 Decision Cert', async () => {
    const { tool: risky } = await mlClient.registerShadowAi({
      toolName: 'ShadyTransriber AI',
      vendor: 'NoDPA Corp',
      department: 'Support',
      discoveredBy: 'ml-lead@acme-ai.example',
      trainsOnUserData: true,
      zeroDataRetention: false,
      dpaSigned: false,
      handlesCustomerPii: true
    });
    assert.equal(risky.riskLevel, 'CRITICAL');

    // Cannot unconditionally approve a tool that trains on customer PII
    await assert.rejects(
      () => officerClient.decideShadowAi(risky.id, { decision: 'APPROVED', reviewer: 'ai-officer@acme-ai.example' }),
      (err) => err.status === 422 && err.code === 'POLICY_VIOLATION'
    );

    const { tool: blocked } = await officerClient.decideShadowAi(risky.id, {
      decision: 'BLOCKED',
      reviewer: 'ai-officer@acme-ai.example',
      notes: 'Blocked due to customer PII model training.'
    });
    assert.equal(blocked.status, 'BLOCKED');

    const jwks = await officerClient.getJwks();
    const check = verifyShadowAiCertificate(blocked.certificate, jwks);
    assert.equal(check.valid, true);
    assert.equal(check.typ, 'AISA1');
    assert.equal(check.payload.decision, 'BLOCKED');
  });

  let criticalIncidentId;

  await t.test('15. EU AI Act Art. 73 Post-Market Incident Statutory Clocks (2d / 10d / 15d)', async () => {
    const detectedAt = '2026-12-06T00:00:00.000Z';
    const { incident: inc2d } = await mlClient.reportIncident({
      systemId: newHighRiskId,
      title: 'Critical Triage Priority Inversion',
      severity: 'WIDESPREAD_CRITICAL',
      detectedAt
    });
    criticalIncidentId = inc2d.id;
    assert.equal(inc2d.statutoryClockDays, 2);
    assert.equal(inc2d.reportingDeadlineAt, '2026-12-08T00:00:00.000Z');
    assert.equal(inc2d.statutoryArticle, 'EU AI Act Art. 73(3)');

    const { incident: inc10d } = await mlClient.reportIncident({
      systemId: newHighRiskId,
      title: 'Serious Clinical Harm Event',
      severity: 'FATAL_OR_CRITICAL_HARM',
      detectedAt
    });
    assert.equal(inc10d.statutoryClockDays, 10);
    assert.equal(inc10d.reportingDeadlineAt, '2026-12-16T00:00:00.000Z');

    // Close the 10d incident cleanly
    const { incident: closed } = await officerClient.updateIncident(inc10d.id, {
      regulatorNotified: true,
      status: 'CLOSED',
      remediationNotes: 'Notified competent national authority and rolled back prompt.'
    });
    assert.equal(closed.status, 'CLOSED');
    assert.ok(closed.regulatorNotifiedAt);
  });

  await t.test('16. CI/CD AI Deploy Gate Evaluates ALLOW vs BLOCK Accurately', async () => {
    // Certified HR Screener -> ALLOW
    const hrGate = await mlClient.evaluateDeployGate('ais_hr_screener');
    assert.equal(hrGate.decision, 'ALLOW');

    // Uncertified Credit Copilot -> BLOCK
    const creditGate = await mlClient.evaluateDeployGate('ais_credit_risk');
    assert.equal(creditGate.decision, 'BLOCK');
    assert.ok(creditGate.reasons.some((r) => r.includes('AIGF1')));

    // Prohibited Workplace Emotion -> BLOCK
    const prohibGate = await mlClient.evaluateDeployGate('ais_workplace_emotion');
    assert.equal(prohibGate.decision, 'BLOCK');
    assert.ok(prohibGate.reasons.some((r) => r.includes('Art. 5')));

    // Certified MedTriage with open WIDESPREAD_CRITICAL incident -> BLOCK until closed
    const blockedByInc = await mlClient.evaluateDeployGate(newHighRiskId);
    assert.equal(blockedByInc.decision, 'BLOCK');
    assert.ok(blockedByInc.reasons.some((r) => r.includes('Art. 73')));

    // Close the critical incident -> MedTriage returns to ALLOW
    await officerClient.updateIncident(criticalIncidentId, { regulatorNotified: true, status: 'CLOSED' });
    const nowAllowed = await mlClient.evaluateDeployGate(newHighRiskId);
    assert.equal(nowAllowed.decision, 'ALLOW');
  });

  await t.test('17. Express requireAiDeployGate Middleware Returns HTTP 451 on Blocked AI Systems', async () => {
    const mwBlocked = requireAiDeployGate(mlClient, 'ais_workplace_emotion');
    let nextCalled = false;
    let capturedBody = '';
    const mockRes = {
      statusCode: 200,
      headers: {},
      setHeader(k, v) { this.headers[k] = v; },
      end(body) { capturedBody = body; }
    };
    await mwBlocked({}, mockRes, () => { nextCalled = true; });
    assert.equal(nextCalled, false);
    assert.equal(mockRes.statusCode, 451);
    assert.equal(JSON.parse(capturedBody).error, 'AI_GOVERNANCE_GATE_BLOCKED');

    const mwAllowed = requireAiDeployGate(mlClient, 'ais_hr_screener');
    const reqAllowed = {};
    let allowedNext = false;
    await mwAllowed(reqAllowed, mockRes, () => { allowedNext = true; });
    assert.equal(allowedNext, true);
    assert.equal(reqAllowed.aiGovGate.decision, 'ALLOW');
  });

  await t.test('18. Automated Governance Radar Sweep & 24-Hour Cooldown Deduplication', async () => {
    const t0 = new Date('2026-12-06T12:00:00.000Z').toISOString();
    const run1 = await officerClient.runSweep({ simulateNow: t0 });
    assert.ok(run1.emittedCount >= 2);
    assert.equal(run1.suppressedCount, 0);

    // Repeat 1 hour later -> all identical alerts suppressed by 24h cooldown
    const t1 = new Date('2026-12-06T13:00:00.000Z').toISOString();
    const run2 = await officerClient.runSweep({ simulateNow: t1 });
    assert.equal(run2.emittedCount, 0);
    assert.ok(run2.suppressedCount >= run1.emittedCount);

    // Repeat 25 hours later -> cooldown elapsed, alerts re-emit
    const t2 = new Date('2026-12-07T13:30:00.000Z').toISOString();
    const run3 = await officerClient.runSweep({ simulateNow: t2 });
    assert.ok(run3.emittedCount >= 2);
  });

  await t.test('19. EU AI Act & ISO/IEC 42001 Compliance Posture Snapshot (AIGP1)', async () => {
    const snap = await officerClient.createPostureSnapshot();
    assert.ok(snap.readinessScore >= 0 && snap.readinessScore <= 100);
    assert.ok(snap.certificate);
    const jwks = await officerClient.getJwks();
    const check = verifyPostureCertificate(snap.certificate, jwks);
    assert.equal(check.valid, true);
    assert.equal(check.typ, 'AIGP1');
    assert.equal(check.payload.readinessScore, snap.readinessScore);
  });

  await t.test('20. Dual-Key Ed25519 JWKS Rotation & Backward-Compatible Offline Verification', async () => {
    const oldKid = app.state.keys.ed25519[0].kid;
    const rotated = await adminClient.rotateEd25519Key();
    assert.notEqual(rotated.activeKid, oldKid);
    assert.ok(rotated.jwksKids.includes(oldKid));
    assert.ok(rotated.jwksKids.includes(rotated.activeKid));

    // Sign a fresh posture cert with the NEW key
    const newSnap = await officerClient.createPostureSnapshot();
    assert.equal(newSnap.kid, rotated.activeKid);

    // Fetch public JWKS and verify BOTH old AIGF1 cert and new AIGP1 cert offline!
    const jwks = await adminClient.getJwks();
    assert.equal(verifyConformityCertificate(issuedConformityCert, jwks).valid, true);
    assert.equal(verifyPostureCertificate(newSnap.certificate, jwks).valid, true);

    // Tamper payload segment -> verification MUST fail
    const parts = issuedConformityCert.split('.');
    const tampered = `${parts[0]}.${Buffer.from('{"tampered":true}').toString('base64url')}.${parts[2]}`;
    assert.equal(verifyConformityCertificate(tampered, jwks).valid, false);
  });

  let mintedPortal;

  await t.test('21. Zero-Leakage PIN-Gated Customer AI Transparency Portal (AITP1)', async () => {
    mintedPortal = await officerClient.mintPortal({
      customerName: 'Nordic Bank Procurement',
      recipientEmail: 'risk@nordicbank.example',
      pin: '849201',
      ttlDays: 14
    });
    assert.equal(mintedPortal.pinProtected, true);

    // Without PIN -> locked shell only
    const lockedRes = await fetch(`${baseUrl}/api/portal/view`, {
      headers: { 'X-Portal-Token': mintedPortal.token }
    });
    assert.equal(lockedRes.status, 200);
    const lockedJson = await lockedRes.json();
    assert.equal(lockedJson.locked, true);
    assert.equal(lockedJson.systems, undefined);

    // Wrong PIN -> 403
    const badPinRes = await fetch(`${baseUrl}/api/portal/view`, {
      headers: { 'X-Portal-Token': mintedPortal.token, 'X-Portal-Pin': '000000' }
    });
    assert.equal(badPinRes.status, 403);

    // Correct PIN -> unlocked Zero-Leakage buyer view
    const openRes = await fetch(`${baseUrl}/api/portal/view`, {
      headers: { 'X-Portal-Token': mintedPortal.token, 'X-Portal-Pin': '849201' }
    });
    assert.equal(openRes.status, 200);
    const view = await openRes.json();
    assert.equal(view.locked, false);
    assert.ok(view.systems.some((s) => s.id === 'ais_hr_screener'));
    assert.ok(view.systems.some((s) => s.id === newHighRiskId));

    // Zero-Leakage assertions: NO prohibited systems, NO draft systems, NO shadow-AI, NO vault ciphertexts, NO API keys
    const rawStr = JSON.stringify(view);
    assert.equal(rawStr.includes('ais_workplace_emotion'), false);
    assert.equal(rawStr.includes('ais_credit_risk'), false);
    assert.equal(rawStr.includes('FreePDF-AI-Summarizer'), false);
    assert.equal(rawStr.includes('ShadyTransriber'), false);
    assert.equal(rawStr.includes('ciphertextB64'), false);
    assert.equal(rawStr.includes('ag_adm_'), false);
  });

  await t.test('22. Instant Portal Token JTI Revocation', async () => {
    const rev = await officerClient.revokePortal(mintedPortal.jti);
    assert.equal(rev.revoked, true);

    const afterRevoke = await fetch(`${baseUrl}/api/portal/view`, {
      headers: { 'X-Portal-Token': mintedPortal.token, 'X-Portal-Pin': '849201' }
    });
    assert.equal(afterRevoke.status, 401);
    const body = await afterRevoke.json();
    assert.equal(body.code, 'TOKEN_REVOKED');
  });

  await t.test('23. SSRF Webhook Guard Blocks Loopback, RFC1918, Cloud Metadata & Embedded Creds', async () => {
    const badUrls = [
      'http://127.0.0.1:9999/hook',
      'http://localhost:8080/hook',
      'http://169.254.169.254/latest/meta-data/',
      'http://10.0.0.5/internal',
      'http://192.168.1.10/admin',
      'http://[::1]:3000/hook',
      'http://metadata.google.internal/computeMetadata',
      'https://user:pass@hooks.example.com/hook'
    ];
    for (const url of badUrls) {
      await assert.rejects(
        () => officerClient.registerWebhook({ url, events: ['*'] }),
        (err) => err.status === 400 && err.code === 'SSRF_BLOCKED' && !err.message.includes('Invalid webhook URL'),
        `Expected specific SSRF block for ${url}`
      );
    }
  });

  await t.test('24. Dual-Secret HMAC-SHA256 Webhook Delivery, Rotation & Express Middleware Verification', async () => {
    const received = [];
    const receiver = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        received.push({ headers: req.headers, rawBody: Buffer.concat(chunks).toString('utf8') });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"ok":true}');
      });
    });
    await new Promise((resolve) => receiver.listen(0, '127.0.0.1', resolve));
    const hookPort = receiver.address().port;

    const whSrv = await startTestServer({ allowLoopbackWebhooks: true });
    const whClient = new AIGovForgeClient({ baseUrl: whSrv.baseUrl, apiKey: DEFAULT_KEYS.admin });
    try {
      const reg = await whClient.registerWebhook({
        url: `http://127.0.0.1:${hookPort}/events`,
        events: ['*']
      });
      const oldSecret = reg.secret;

      const rot = await whClient.rotateWebhookSecret(reg.id, { graceHours: 24 });
      const newSecret = rot.secret;

      const ping = await whClient.testWebhook(reg.id);
      assert.equal(ping.delivery.ok, true);
      assert.equal(received.length, 1);

      const ev = received[0];
      assert.equal(verifyWebhookSignature(ev.rawBody, ev.headers, newSecret).matched, 'primary');
      assert.equal(verifyWebhookSignature(ev.rawBody, ev.headers, oldSecret).matched, 'secondary');
      assert.equal(verifyWebhookSignature(ev.rawBody, ev.headers, 'wrong_secret').valid, false);

      // Express webhook middleware check
      const mw = aiGovForgeWebhookMiddleware(newSecret);
      let okNext = false;
      const reqMock = { rawBody: ev.rawBody, headers: ev.headers };
      mw(reqMock, { setHeader() {}, end() {} }, () => { okNext = true; });
      assert.equal(okNext, true);
      assert.equal(reqMock.aiGovWebhook.matched, 'primary');
    } finally {
      await whSrv.app.close();
      await new Promise((resolve) => receiver.close(resolve));
    }
  });

  await t.test('25. Tamper-Evident SHA-256 Audit Chain Verification & Tamper Detection', async () => {
    const clean = await auditorClient.verifyAudit();
    assert.equal(clean.valid, true);
    assert.ok(clean.checked >= 15);

    // Temporarily tamper an audit entry -> verify MUST catch it
    const target = app.state.auditLog[2];
    const origAction = target.action;
    target.action = 'TAMPERED_ACTION';
    const broken = await auditorClient.verifyAudit();
    assert.equal(broken.valid, false);
    assert.equal(broken.brokenAtSeq, target.seq);
    target.action = origAction;
  });

  await t.test('26. UTF-8 BOM + Formula-Injection-Safe CSV Exports (Wire Bytes & SDK Preservation)', async () => {
    // Register a system with a CSV formula injection attempt
    await mlClient.registerSystem({
      name: '=HYPERLINK("http://evil.example","Click")',
      ownerEmail: 'ml-lead@acme-ai.example',
      provider: '+SUM(A1:A5)'
    });

    // Raw HTTP wire bytes check for UTF-8 BOM (0xEF 0xBB 0xBF)
    const rawRes = await fetch(`${baseUrl}/api/exports/systems.csv`, {
      headers: { 'X-API-Key': DEFAULT_KEYS.auditor }
    });
    assert.equal(rawRes.status, 200);
    const bytes = new Uint8Array(await rawRes.arrayBuffer());
    assert.deepEqual(Array.from(bytes.slice(0, 3)), [0xef, 0xbb, 0xbf]);

    // SDK BOM preservation + formula neutralization
    const csvStr = await auditorClient.exportSystemsCsv();
    assert.equal(csvStr.charCodeAt(0), 0xfeff);
    assert.ok(csvStr.includes(`"'=HYPERLINK(`));
    assert.ok(csvStr.includes(`"'+SUM(A1:A5)"`));

    const friaCsv = await auditorClient.exportFriasCsv();
    assert.equal(friaCsv.charCodeAt(0), 0xfeff);
    const shadowCsv = await auditorClient.exportShadowAiCsv();
    assert.equal(shadowCsv.charCodeAt(0), 0xfeff);
    const auditCsv = await auditorClient.exportAuditCsv();
    assert.equal(auditCsv.charCodeAt(0), 0xfeff);
  });

  await t.test('27. Printable A4 EU AI Act Dossier HTML (XSS-Escaped) & ISO/IEC 42001 SoA JSON', async () => {
    await mlClient.registerSystem({
      name: '<script>alert("xss")</script> SafeModel',
      ownerEmail: 'ml-lead@acme-ai.example'
    });

    const html = await auditorClient.getDossierHtml();
    assert.ok(html.includes('EU AI ACT (REG. 2024/1689)'));
    assert.equal(html.includes('<script>alert("xss")</script>'), false);
    assert.ok(html.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));

    const soa = await auditorClient.exportIso42001Soa();
    assert.equal(soa.auditChainIntegrity.valid, true);
    assert.ok(Array.isArray(soa.controls) && soa.controls.length >= 9);
  });

  await t.test('28. Prometheus /metrics & Real-Time SSE /api/events Broadcast', async () => {
    const mRes = await fetch(`${baseUrl}/metrics`, { headers: { 'X-API-Key': DEFAULT_KEYS.observer } });
    assert.equal(mRes.status, 200);
    const metrics = await mRes.text();
    assert.ok(metrics.includes('aigovforge_readiness_score'));
    assert.ok(metrics.includes('aigovforge_systems_total{tier="HIGH_RISK"}'));

    // Connect SSE client and verify live event arrival
    const sseReceived = await new Promise((resolve, reject) => {
      const req = http.get(
        `${baseUrl}/api/events`,
        { headers: { 'X-API-Key': DEFAULT_KEYS.observer } },
        (res) => {
          let buf = '';
          res.on('data', (chunk) => {
            buf += chunk.toString('utf8');
            if (buf.includes('event: connected') && !req._triggered) {
              req._triggered = true;
              officerClient.createPostureSnapshot().catch(reject);
            }
            if (buf.includes('event: posture.snapshot')) {
              req.destroy();
              resolve(buf);
            }
          });
        }
      );
      req.on('error', (e) => {
        if (e.code !== 'ECONNRESET') reject(e);
      });
      setTimeout(() => {
        req.destroy();
        reject(new Error('SSE timeout'));
      }, 4000);
    });
    assert.ok(sseReceived.includes('event: posture.snapshot'));
  });

  await t.test('29. Official Async CLI (summary, deploy-gate exit 0 & 2, verify-audit, verify-cert)', async () => {
    const sum = await execFileAsync(process.execPath, [CLI_PATH, 'summary', '--url', baseUrl, '--key', DEFAULT_KEYS.admin, '--json']);
    const sumJson = JSON.parse(sum.stdout);
    assert.equal(sumJson.auditIntegrity.valid, true);

    // ALLOW -> exit code 0
    const allow = await execFileAsync(process.execPath, [CLI_PATH, 'deploy-gate', 'ais_hr_screener', '--url', baseUrl, '--key', DEFAULT_KEYS.admin]);
    assert.equal(JSON.parse(allow.stdout).decision, 'ALLOW');

    // BLOCK -> exit code 2
    await assert.rejects(
      () => execFileAsync(process.execPath, [CLI_PATH, 'deploy-gate', 'ais_workplace_emotion', '--url', baseUrl, '--key', DEFAULT_KEYS.admin]),
      (err) => err.code === 2 && JSON.parse(err.stdout).decision === 'BLOCK'
    );

    const aud = await execFileAsync(process.execPath, [CLI_PATH, 'verify-audit', '--url', baseUrl, '--key', DEFAULT_KEYS.auditor]);
    assert.equal(JSON.parse(aud.stdout).valid, true);

    const cert = await execFileAsync(process.execPath, [
      CLI_PATH,
      'verify-cert',
      '--cert',
      issuedConformityCert,
      '--typ',
      'AIGF1',
      '--url',
      baseUrl
    ]);
    assert.equal(JSON.parse(cert.stdout).valid, true);
  });

  await t.test('30. Atomic JSON Persistence Across Restart & Prototype Pollution Immunity', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aigovforge-test-'));
    const dataFile = path.join(tmpDir, 'state.json');
    const srv1 = await startTestServer({ dataFile });
    try {
      const c1 = new AIGovForgeClient({ baseUrl: srv1.baseUrl, apiKey: DEFAULT_KEYS.ml_lead });
      // Send payload containing __proto__ pollution attempt
      const res = await fetch(`${srv1.baseUrl}/api/systems`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': DEFAULT_KEYS.ml_lead },
        body: '{"name":"Persistent Persisted AI","__proto__":{"polluted":true},"constructor":{"prototype":{"evil":true}}}'
      });
      assert.equal(res.status, 201);
      assert.equal(({}).polluted, undefined);
      assert.equal(({}).evil, undefined);
      const { system } = await res.json();
      assert.equal(system.name, 'Persistent Persisted AI');

      await srv1.app.close();

      // Restart server from the same JSON file -> verify persisted system & intact audit chain
      const srv2 = await startTestServer({ dataFile });
      try {
        const c2 = new AIGovForgeClient({ baseUrl: srv2.baseUrl, apiKey: DEFAULT_KEYS.auditor });
        const loaded = await c2.getSystem(system.id);
        assert.equal(loaded.system.name, 'Persistent Persisted AI');
        const auditCheck = await c2.verifyAudit();
        assert.equal(auditCheck.valid, true);
      } finally {
        await srv2.app.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
