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

const {
  parseUsdToCents,
  formatCentsUsd,
  addDaysUtc,
  diffDaysUtc,
  validateOutboundUrl
} = require('../src/security');
const { computeLineDiff } = require('../src/redline-engine');
const { createContractForgeServer } = require('../src/server');
const {
  ContractForgeClient,
  verifyLegalApprovalCertOffline,
  verifyObligationCertOffline,
  verifyRenewalKillSwitchCertOffline,
  verifyPostureCertOffline,
  verifyWebhookSignature,
  contractForgeWebhookMiddleware,
  requireContractCleared
} = require('../sdk/index');

const CLI_PATH = path.join(__dirname, '..', 'bin', 'contractforge.js');
const PUBLIC_DIR = path.join(__dirname, '..', 'public');

function startTestServer(opts = {}) {
  const srv = createContractForgeServer({
    dataFile: opts.dataFile || null,
    seedDemo: opts.seedDemo !== false,
    allowLocalTestWebhooks: Boolean(opts.allowLocalTestWebhooks)
  });
  return srv.start(0, '127.0.0.1').then((info) => ({ srv, ...info }));
}

function makeClients(baseUrl, demoKeys) {
  return {
    admin: new ContractForgeClient({ baseUrl, apiKey: demoKeys.admin, actorEmail: 'admin@acme.example' }),
    legal: new ContractForgeClient({ baseUrl, apiKey: demoKeys.legal_counsel, actorEmail: 'counsel@acme.example' }),
    finance: new ContractForgeClient({ baseUrl, apiKey: demoKeys.finance_approver, actorEmail: 'cfo@acme.example' }),
    revops: new ContractForgeClient({ baseUrl, apiKey: demoKeys.revops_owner, actorEmail: 'revops@acme.example' }),
    auditor: new ContractForgeClient({ baseUrl, apiKey: demoKeys.auditor, actorEmail: 'auditor@external.example' }),
    observer: new ContractForgeClient({ baseUrl, apiKey: demoKeys.observer, actorEmail: 'viewer@acme.example' })
  };
}

test('01. Health endpoint, exact integer-cent math & UTC calendar helpers', async () => {
  assert.equal(parseUsdToCents('$144,000.55'), 14_400_055);
  assert.equal(parseUsdToCents('19.995'), 2000);
  assert.equal(formatCentsUsd(14_400_055), '$144,000.55');
  assert.equal(formatCentsUsd(-5025, 'EUR'), '-€50.25');
  assert.equal(addDaysUtc('2026-12-31', -30), '2026-12-01');
  assert.equal(diffDaysUtc('2026-12-01', '2026-12-31'), 30);

  const { srv, baseUrl } = await startTestServer();
  try {
    const client = new ContractForgeClient({ baseUrl });
    const h = await client.health();
    assert.equal(h.status, 'ok');
    assert.equal(h.product, 'ContractForge');
    assert.equal(h.auditValid, true);
    assert.ok(h.contractsCount >= 4);
  } finally {
    await srv.close();
  }
});

test('02. Deterministic MSA/DPA Playbook Risk Scorer classifies blockers, escalations & standards', async () => {
  const { srv, baseUrl } = await startTestServer();
  try {
    const { legal } = makeClients(baseUrl, srv.seedInfo.demoKeys);
    const badRes = await legal.analyzeClause({
      text: 'Vendor accepts unlimited liability and work made for hire transfer of background IP. Breach notification within 12 hours. Auto-renew requires 90 days prior notice with 15% annual uplift.',
      financials: { acvCents: 12_000_000 }
    });
    assert.equal(badRes.assessment.riskBand, 'CRITICAL');
    assert.ok(badRes.assessment.riskScore >= 80);
    assert.ok(badRes.assessment.blockerCount >= 4);
    assert.equal(badRes.assessment.dualControlRequired, true);
    assert.ok(badRes.assessment.requiredApproverTracks.includes('LEGAL'));
    assert.ok(badRes.assessment.requiredApproverTracks.includes('FINANCE'));

    const cleanRes = await legal.analyzeClause({
      text: 'Mutual cap equal to twelve (12) months fees paid. GDPR 72 hours breach notice. 99.9% uptime with 10% of monthly fees credit as sole and exclusive remedy. Annual upfront Net 30. Not exceed 5% CPI cap. 30 days prior notice.',
      financials: { acvCents: 2_000_000 }
    });
    assert.equal(cleanRes.assessment.riskBand, 'LOW');
    assert.equal(cleanRes.assessment.riskScore, 0);
    assert.equal(cleanRes.assessment.blockerCount, 0);
  } finally {
    await srv.close();
  }
});

test('03. Custom Workspace Playbook Rule CRUD impacts live risk scoring', async () => {
  const { srv, baseUrl } = await startTestServer();
  try {
    const { legal } = makeClients(baseUrl, srv.seedInfo.demoKeys);
    const created = await legal.upsertPlaybookRule({
      clauseType: 'AI_TRAINING_OPT_OUT',
      title: 'Zero Customer Data AI Training Guarantee',
      standardPosition: 'Vendor shall never train foundation models on Customer Data.',
      fallbackTier1: 'Opt-in anonymized telemetry only.',
      redlineBlocker: 'Permits Vendor to train public LLMs on Customer Data.',
      approverTrack: 'LEGAL',
      blockerPatterns: ['train public models on customer data'],
      standardPatterns: ['never train models on customer data'],
      weights: { STANDARD: 0, FALLBACK_APPROVED: 5, ESCALATION_REQUIRED: 15, REDLINE_BLOCKER: 40 }
    });
    assert.equal(created.rule.clauseType, 'AI_TRAINING_OPT_OUT');

    const check = await legal.analyzeClause({
      text: 'Vendor may train public models on customer data without notice.'
    });
    const hit = check.assessment.findings.find((f) => f.clauseType === 'AI_TRAINING_OPT_OUT');
    assert.ok(hit);
    assert.equal(hit.tier, 'REDLINE_BLOCKER');
    assert.equal(hit.riskPoints, 40);
  } finally {
    await srv.close();
  }
});

test('04. Contract CRUD, auto-risk scoring, version pinning & filtered query', async () => {
  const { srv, baseUrl } = await startTestServer();
  try {
    const { revops } = makeClients(baseUrl, srv.seedInfo.demoKeys);
    const res = await revops.createContract({
      title: 'Northstar Logistics MSA',
      counterparty: 'Northstar Logistics LLC',
      direction: 'SELL_SIDE',
      contractType: 'MSA',
      acvUsd: 35000,
      endDate: '2027-11-30',
      noticePeriodDays: 30,
      cpiCapBps: 400,
      liabilityCapType: '12mo',
      bodyText: '12 months fees cap. Net 30. Delaware governing law.'
    });
    assert.equal(res.contract.currentVersion, 1);
    assert.equal(res.contract.financials.acvCents, 3_500_000);
    assert.equal(res.contract.riskAssessment.riskBand, 'LOW');
    assert.equal(res.contract.contentSha256.length, 64);

    const filtered = await revops.listContracts({ q: 'Northstar', direction: 'SELL_SIDE' });
    assert.equal(filtered.contracts.length, 1);
    assert.equal(filtered.contracts[0].id, res.contract.id);
  } finally {
    await srv.close();
  }
});

test('05. Pure-JS LCS line diff engine & material version bump invalidates prior approvals', async () => {
  const diffUnit = computeLineDiff('Line A\nLine B\nLine C', 'Line A\nLine B2\nLine C\nLine D');
  assert.equal(diffUnit.changed, true);
  assert.equal(diffUnit.added, 2);
  assert.equal(diffUnit.removed, 1);
  assert.equal(diffUnit.unchanged, 2);

  const { srv, baseUrl } = await startTestServer();
  try {
    const { revops, legal } = makeClients(baseUrl, srv.seedInfo.demoKeys);
    const { contract } = await revops.createContract({
      title: 'Version Bump Test MSA',
      counterparty: 'Apex Tech',
      acvUsd: 60000,
      bodyText: 'Clause 1: Net 30\nClause 2: 12 months fees cap.'
    });
    // Approve Legal on v1
    await legal.approveDeviation(contract.id, { track: 'LEGAL', justification: 'v1 looks good' });

    // Bump to v2 with uncapped liability
    const v2 = await revops.addContractVersion(contract.id, {
      bodyText: 'Clause 1: Net 30\nClause 2: Vendor accepts unlimited liability.',
      summary: 'Counterparty inserted unlimited liability'
    });
    assert.equal(v2.version.version, 2);
    assert.equal(v2.riskAssessment.blockerCount, 1);

    const diffApi = await legal.diffContractVersions(contract.id, 1, 2);
    assert.equal(diffApi.diff.added, 1);
    assert.equal(diffApi.diff.removed, 1);

    const updated = await legal.getContract(contract.id);
    assert.equal(updated.contract.approvals[0].supersededByVersion, 2);
  } finally {
    await srv.close();
  }
});

test('06. Counterparty redline submission, risk preview & Legal accept/counter/reject workflow', async () => {
  const { srv, baseUrl } = await startTestServer();
  try {
    const { legal } = makeClients(baseUrl, srv.seedInfo.demoKeys);
    const openBefore = await legal.listRedlines({ contractId: 'ctr_initech_msa', status: 'OPEN' });
    assert.equal(openBefore.redlines.length, 1);

    const resolved = await legal.resolveRedline(openBefore.redlines[0].id, {
      decision: 'ACCEPTED',
      resolutionNote: 'Accepted 2x Supercap fallback tier'
    });
    assert.equal(resolved.proposal.status, 'ACCEPTED');
    assert.equal(resolved.newVersion.version, 2);
    // Accepting 2x supercap replaced unlimited liability text
    assert.ok(resolved.contract.bodyText.includes('2x supercap'));
  } finally {
    await srv.close();
  }
});

test('07. Strict Segregation of Duties blocks self-approval (409 SELF_APPROVAL_FORBIDDEN)', async () => {
  const { srv, baseUrl } = await startTestServer();
  try {
    const { legal } = makeClients(baseUrl, srv.seedInfo.demoKeys);
    const { contract } = await legal.createContract({
      title: 'SoD Self-Approval Guard Test',
      counterparty: 'SelfTest Corp',
      acvUsd: 80000,
      ownerEmail: 'counsel@acme.example',
      submittedBy: 'counsel@acme.example',
      bodyText: 'Unlimited liability test clause.'
    }, 'counsel@acme.example');

    await assert.rejects(
      () => legal.approveDeviation(contract.id, { track: 'LEGAL', justification: 'Trying to self-approve' }, 'counsel@acme.example'),
      (err) => err.status === 409 && err.code === 'SELF_APPROVAL_FORBIDDEN'
    );
  } finally {
    await srv.close();
  }
});

test('08. Dual-Control Distinct Actors blocks same admin approving both Legal & Finance (409)', async () => {
  const { srv, baseUrl } = await startTestServer();
  try {
    const { revops, admin } = makeClients(baseUrl, srv.seedInfo.demoKeys);
    const { contract } = await revops.createContract({
      title: 'Dual Control Distinct Actor Test',
      counterparty: 'MegaBank Inc.',
      acvUsd: 250000,
      liabilityCapType: 'uncapped',
      bodyText: 'Vendor accepts unlimited liability.'
    }, 'revops@acme.example');

    await admin.approveDeviation(contract.id, { track: 'LEGAL', justification: 'Legal review done' }, 'alice.admin@acme.example');
    await assert.rejects(
      () => admin.approveDeviation(contract.id, { track: 'FINANCE', justification: 'Same person Finance try' }, 'alice.admin@acme.example'),
      (err) => err.status === 409 && err.code === 'DUAL_CONTROL_DISTINCT_ACTORS_REQUIRED'
    );
  } finally {
    await srv.close();
  }
});

test('09. Hard Legal Execution Gate blocks missing sign-offs/open redlines and issues CTLA1 upon clearance', async () => {
  const { srv, baseUrl } = await startTestServer();
  try {
    const { revops, legal, finance } = makeClients(baseUrl, srv.seedInfo.demoKeys);
    const { contract } = await revops.createContract({
      title: 'Execution Gate Verification MSA',
      counterparty: 'ClearedCorp',
      acvUsd: 120000,
      liabilityCapType: 'uncapped',
      bodyText: 'Vendor accepts unlimited liability.'
    }, 'revops@acme.example');

    // Attempt execution without approvals -> 409 LEGAL_GATE_BLOCKED
    await assert.rejects(
      () => legal.executeContract(contract.id, { counterpartySigner: 'GC Bob' }),
      (err) => err.status === 409 && err.code === 'LEGAL_GATE_BLOCKED'
    );

    // Grant LEGAL + FINANCE by two distinct actors
    await legal.approveDeviation(contract.id, { track: 'LEGAL', justification: 'Approved w/ cyber policy endorsement' }, 'gc@acme.example');
    const finRes = await finance.approveDeviation(contract.id, { track: 'FINANCE', justification: 'Margin covers insurance rider' }, 'cfo@acme.example');
    assert.equal(finRes.allTracksSatisfied, true);
    assert.ok(finRes.certificate && finRes.certificate.certType === 'CTLA1');

    // Now execute cleanly
    const execRes = await legal.executeContract(contract.id, { counterpartySigner: 'GC Bob' }, 'gc@acme.example');
    assert.equal(execRes.contract.status, 'EXECUTED');
    assert.ok(execRes.vaultDoc.id.startsWith('vdoc_'));
    assert.equal(execRes.certificate.certType, 'CTLA1');

    const jwks = await legal.getJwks();
    const verified = verifyLegalApprovalCertOffline(execRes.certificate.token, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.contractId, contract.id);
    assert.equal(verified.payload.contentSha256, execRes.contract.contentSha256);
  } finally {
    await srv.close();
  }
});

test('10. Zero-Downtime Dual-Key Ed25519 JWKS Rotation verifies both pre- and post-rotation certs + rejects tamper', async () => {
  const { srv, baseUrl } = await startTestServer();
  try {
    const { admin } = makeClients(baseUrl, srv.seedInfo.demoKeys);
    const cert1 = await admin.certifyPosture();
    const kid1 = cert1.certificate.kid;

    const rot = await admin.rotateSigningKey();
    assert.notEqual(rot.activeKid, kid1);
    assert.equal(rot.jwks.keys.length, 2);

    const cert2 = await admin.certifyPosture();
    assert.equal(cert2.certificate.kid, rot.activeKid);

    const jwks = await admin.getJwks();
    assert.equal(verifyPostureCertOffline(cert1.certificate.token, jwks).valid, true);
    assert.equal(verifyPostureCertOffline(cert2.certificate.token, jwks).valid, true);

    // Tamper payload character -> verification must fail
    const parts = cert2.certificate.token.split('.');
    const tamperedPayload = Buffer.from(JSON.stringify({ hacked: true })).toString('base64url');
    const tampered = `${parts[0]}.${tamperedPayload}.${parts[2]}`;
    const badCheck = verifyPostureCertOffline(tampered, jwks);
    assert.equal(badCheck.valid, false);
    assert.equal(badCheck.code, 'CERT_SIG_INVALID');
  } finally {
    await srv.close();
  }
});

test('11. Auto-Renewal Radar computes exact UTC opt-out deadlines, urgency buckets & CPI uplift exposure', async () => {
  const { srv, baseUrl } = await startTestServer();
  try {
    const { revops, finance } = makeClients(baseUrl, srv.seedInfo.demoKeys);
    await revops.createContract({
      id: 'ctr_missed_window_test',
      title: 'Missed Auto-Renew Vendor',
      counterparty: 'TrapSaaS Inc.',
      direction: 'BUY_SIDE',
      acvUsd: 50000,
      endDate: '2026-12-30',
      autoRenew: true,
      noticePeriodDays: 60, // Opt-out deadline was 2026-10-31
      cpiCapBps: 1000 // 10% = $5,000 uplift
    });

    const radar = await finance.getRenewalRadar({ asOfDate: '2026-12-06' });
    const trap = radar.items.find((i) => i.contractId === 'ctr_missed_window_test');
    assert.ok(trap);
    assert.equal(trap.optOutDeadline, '2026-10-31');
    assert.equal(trap.urgency, 'MISSED_WINDOW');
    assert.equal(trap.projectedUpliftCents, 500_000);
    assert.equal(trap.projectedRenewalAcvCents, 5_500_000);
    assert.equal(trap.lockedAutoRenewRiskCents, 5_500_000);
  } finally {
    await srv.close();
  }
});

test('12. Auto-Renewal Kill-Switch neutralizes spend exposure, vaults notice & issues Ed25519 CTRN1 cert', async () => {
  const { srv, baseUrl } = await startTestServer();
  try {
    const { finance } = makeClients(baseUrl, srv.seedInfo.demoKeys);
    const beforeRadar = await finance.getRenewalRadar({ direction: 'BUY_SIDE' });
    const legacyBefore = beforeRadar.items.find((i) => i.contractId === 'ctr_legacycrm_vendor');
    assert.ok(legacyBefore.lockedAutoRenewRiskCents > 0);

    const ks = await finance.triggerKillSwitch('ctr_legacycrm_vendor', {
      actionType: 'NON_RENEWAL_OPT_OUT',
      reason: 'Consolidating CRM seats; rejecting 12% renewal escalator'
    });
    assert.equal(ks.contract.status, 'OPTED_OUT');
    assert.equal(ks.certificate.certType, 'CTRN1');
    assert.ok(ks.noticeText.includes('FORMAL NOTICE OF NON-RENEWAL'));

    const jwks = await finance.getJwks();
    const v = verifyRenewalKillSwitchCertOffline(ks.certificate.token, jwks);
    assert.equal(v.valid, true);
    assert.equal(v.payload.timelyBeforeDeadline, true);
    assert.equal(v.payload.avoidedExposureCents, legacyBefore.projectedRenewalAcvCents);

    const afterRadar = await finance.getRenewalRadar({ direction: 'BUY_SIDE' });
    const legacyAfter = afterRadar.items.find((i) => i.contractId === 'ctr_legacycrm_vendor');
    assert.equal(legacyAfter.lockedAutoRenewRiskCents, 0);

    // Triggering again must fail with 409
    await assert.rejects(
      () => finance.triggerKillSwitch('ctr_legacycrm_vendor', {}),
      (err) => err.status === 409 && err.code === 'KILL_SWITCH_ALREADY_TRIGGERED'
    );
  } finally {
    await srv.close();
  }
});

test('13. Obligation SLA tracker requires evidence, issues Ed25519 CTOB1 & schedules recurrence', async () => {
  const { srv, baseUrl } = await startTestServer();
  try {
    const { legal } = makeClients(baseUrl, srv.seedInfo.demoKeys);
    const listBefore = await legal.listObligations({ contractId: 'ctr_globex_msa' });
    const overdueSoc2 = listBefore.items.find((o) => o.category === 'SOC2_REPORT_DELIVERY');
    assert.ok(overdueSoc2);
    assert.equal(overdueSoc2.radarState, 'OVERDUE');

    await assert.rejects(
      () => legal.fulfillObligation(overdueSoc2.id, 'ok'),
      (err) => err.status === 400 && err.code === 'OBLIGATION_EVIDENCE_REQUIRED'
    );

    const done = await legal.fulfillObligation(overdueSoc2.id, 'SOC2 Type II 2026 report delivered via TrustForge NDA portal #TF-902');
    assert.equal(done.obligation.status, 'FULFILLED');
    assert.equal(done.certificate.certType, 'CTOB1');
    assert.ok(done.nextRecurrence);
    assert.equal(done.nextRecurrence.status, 'OPEN');

    const jwks = await legal.getJwks();
    const verified = verifyObligationCertOffline(done.certificate.token, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.obligationId, overdueSoc2.id);
  } finally {
    await srv.close();
  }
});

test('14. Idempotent 24h-Cooldown Governance Radar Sweep suppresses duplicate alerts unless forced', async () => {
  const { srv, baseUrl } = await startTestServer();
  try {
    const { admin } = makeClients(baseUrl, srv.seedInfo.demoKeys);
    const run1 = await admin.runRadarSweep({ force: false });
    assert.ok(run1.alertsFired >= 2);
    assert.equal(run1.suppressedCount, 0);

    const run2 = await admin.runRadarSweep({ force: false });
    assert.equal(run2.alertsFired, 0);
    assert.ok(run2.suppressedCount >= 2);

    const run3 = await admin.runRadarSweep({ force: true });
    assert.ok(run3.alertsFired >= 2);
  } finally {
    await srv.close();
  }
});

test('15. Deterministic Deal Gate blocks high-risk/unexecuted/critical-overdue deals and allows cleared deals', async () => {
  const { srv, baseUrl } = await startTestServer();
  try {
    const { legal } = makeClients(baseUrl, srv.seedInfo.demoKeys);
    // ctr_initech_msa is unexecuted + high risk -> BLOCK
    const gateBlocked = await legal.evaluateDealGate({ contractId: 'ctr_initech_msa', requireExecuted: true });
    assert.equal(gateBlocked.decision, 'BLOCK');
    assert.ok(gateBlocked.reasons.length >= 2);

    // ctr_globex_msa is EXECUTED but has 1 CRITICAL overdue obligation -> BLOCK until fulfilled
    const gateOverdue = await legal.evaluateDealGate({ contractId: 'ctr_globex_msa', requireExecuted: true });
    assert.equal(gateOverdue.decision, 'BLOCK');

    const obs = await legal.listObligations({ contractId: 'ctr_globex_msa' });
    const soc2 = obs.items.find((o) => o.category === 'SOC2_REPORT_DELIVERY');
    await legal.fulfillObligation(soc2.id, 'Delivered audited SOC2 Type II report');

    const gateCleared = await legal.evaluateDealGate({ contractId: 'ctr_globex_msa', requireExecuted: true });
    assert.equal(gateCleared.decision, 'ALLOW');
  } finally {
    await srv.close();
  }
});

test('16. Express requireContractCleared middleware returns HTTP 451 when blocked & passes when cleared', async () => {
  const { srv, baseUrl } = await startTestServer();
  try {
    const { legal } = makeClients(baseUrl, srv.seedInfo.demoKeys);
    const obs = await legal.listObligations({ contractId: 'ctr_globex_msa' });
    const soc2 = obs.items.find((o) => o.category === 'SOC2_REPORT_DELIVERY');
    await legal.fulfillObligation(soc2.id, 'Fulfilled for middleware gate check');

    const mw = requireContractCleared({ client: legal, requireExecuted: true });

    // Blocked deal -> HTTP 451
    let statusBlocked = 0;
    let bodyBlocked = '';
    await new Promise((resolve) => {
      mw(
        { headers: { 'x-contract-id': 'ctr_initech_msa' } },
        {
          setHeader() {},
          set statusCode(v) { statusBlocked = v; },
          end(payload) { bodyBlocked = payload; resolve(); }
        },
        () => resolve()
      );
    });
    assert.equal(statusBlocked, 451);
    assert.equal(JSON.parse(bodyBlocked).code, 'LEGAL_CLEARANCE_BLOCKED');

    // Cleared deal -> next()
    let passed = false;
    await new Promise((resolve) => {
      mw(
        { headers: { 'x-contract-id': 'ctr_globex_msa' } },
        { setHeader() {}, end() { resolve(); } },
        () => { passed = true; resolve(); }
      );
    });
    assert.equal(passed, true);
  } finally {
    await srv.close();
  }
});

test('17. AES-256-GCM AAD-Bound Contract Vault enforces decrypt reason & detects ciphertext tampering', async () => {
  const { srv, baseUrl } = await startTestServer();
  try {
    const { legal } = makeClients(baseUrl, srv.seedInfo.demoKeys);
    const stored = await legal.storeVaultDocument({
      contractId: 'ctr_globex_msa',
      title: 'Confidential Side Letter — Globex',
      docType: 'side_letter',
      counterparty: 'Globex Financial Inc.',
      content: 'CONFIDENTIAL MFN PRICING ADDENDUM: 10% loyalty rebate on 3-year commit.'
    });

    await assert.rejects(
      () => legal.revealVaultDocument(stored.document.id, ''),
      (err) => err.status === 400 && err.code === 'VAULT_DECRYPT_REASON_REQUIRED'
    );

    const revealed = await legal.revealVaultDocument(stored.document.id, 'External audit review Q4');
    assert.ok(revealed.document.content.includes('CONFIDENTIAL MFN PRICING ADDENDUM'));

    // Tamper stored ciphertext directly -> GCM authentication tag must fail
    const rawRec = srv.store.state.vaultDocuments.find((d) => d.id === stored.document.id);
    const flipped = Buffer.from(rawRec.ciphertextBase64, 'base64');
    flipped[0] ^= 0xff;
    rawRec.ciphertextBase64 = flipped.toString('base64');

    await assert.rejects(
      () => legal.revealVaultDocument(stored.document.id, 'Tamper check audit'),
      (err) => err.status === 409 && err.code === 'VAULT_DECRYPT_INTEGRITY_FAILED'
    );
  } finally {
    await srv.close();
  }
});

test('18. AES-256-GCM Zero-Downtime KEK Rotation re-wraps all vault documents cleanly', async () => {
  const { srv, baseUrl } = await startTestServer();
  try {
    const { admin } = makeClients(baseUrl, srv.seedInfo.demoKeys);
    const before = await admin.listVaultDocuments();
    const oldKeyId = before.activeKeyId;
    assert.ok(before.documents.length >= 3);
    const sampleDoc = before.documents[0];

    const rot = await admin.rotateVaultKey();
    assert.notEqual(rot.activeKeyId, oldKeyId);
    assert.equal(rot.rewrappedCount, before.documents.length);

    const afterReveal = await admin.revealVaultDocument(sampleDoc.id, 'Post-KEK rotation verification');
    assert.equal(afterReveal.document.keyId, rot.activeKeyId);
    assert.equal(afterReveal.document.plaintextSha256, sampleDoc.plaintextSha256);
  } finally {
    await srv.close();
  }
});

test('19. Zero-Leakage PIN-Gated Counterparty Review Portal strips internal notes & allows redline submission', async () => {
  const { srv, baseUrl } = await startTestServer();
  try {
    const anon = new ContractForgeClient({ baseUrl });
    const { demoPortalToken, demoPortalPin } = srv.seedInfo;

    // Wrong PIN -> 401
    await assert.rejects(
      () => anon.viewPortalAsCounterparty(demoPortalToken, '000000'),
      (err) => err.status === 401 && err.code === 'PORTAL_PIN_INVALID'
    );

    const view = await anon.viewPortalAsCounterparty(demoPortalToken, demoPortalPin);
    assert.equal(view.contract.id, 'ctr_initech_msa');
    const serialized = JSON.stringify(view);
    // Strict zero-leakage assertions: internal notes, walk-away floor, and fallback playbooks MUST NOT appear
    assert.equal(view.contract.internalNotes, undefined);
    assert.equal(view.contract.internalWalkAwayCents, undefined);
    assert.equal(serialized.includes('19000000'), false);
    assert.equal(serialized.includes('fallback floor is 2x Supercap'), false);

    // Submit redline from external counterparty counsel
    const red = await anon.submitPortalRedline(demoPortalToken, demoPortalPin, {
      clauseType: 'PAYMENT_TERMS',
      originalText: '3. Payment Terms: Invoiced Net 60 upon PO issuance.',
      proposedText: '3. Payment Terms: Invoiced Net 45 upon PO issuance.',
      rationale: 'Treasury approved Net 45 compromise',
      submittedBy: 'external.gc@initech.example'
    });
    assert.equal(red.proposal.status, 'OPEN');
    assert.equal(red.proposal.riskPreview, undefined); // Internal playbook risk preview stripped!
  } finally {
    await srv.close();
  }
});

test('20. Instant Counterparty Portal JTI Revocation immediately invalidates active links (401 TOKEN_REVOKED)', async () => {
  const { srv, baseUrl } = await startTestServer();
  try {
    const { legal } = makeClients(baseUrl, srv.seedInfo.demoKeys);
    const anon = new ContractForgeClient({ baseUrl });

    const created = await legal.createPortal({
      contractId: 'ctr_initech_msa',
      pin: '778899'
    });
    const okView = await anon.viewPortalAsCounterparty(created.token, '778899');
    assert.equal(okView.contract.id, 'ctr_initech_msa');

    const rev = await legal.revokePortal(created.portal.id);
    assert.equal(rev.revoked, true);

    await assert.rejects(
      () => anon.viewPortalAsCounterparty(created.token, '778899'),
      (err) => err.status === 401 && err.code === 'TOKEN_REVOKED'
    );
  } finally {
    await srv.close();
  }
});

test('21. Scoped 6-Role RBAC enforcement & dynamic API key provisioning', async () => {
  const { srv, baseUrl } = await startTestServer();
  try {
    const { admin, observer, revops, finance } = makeClients(baseUrl, srv.seedInfo.demoKeys);

    // Observer cannot create contracts -> 403
    await assert.rejects(
      () => observer.createContract({ title: 'Blocked', counterparty: 'X' }),
      (err) => err.status === 403 && err.code === 'FORBIDDEN'
    );
    // RevOps cannot execute contracts -> 403
    await assert.rejects(
      () => revops.executeContract('ctr_initech_msa'),
      (err) => err.status === 403 && err.code === 'FORBIDDEN'
    );
    // Finance cannot grant LEGAL approval track -> 403
    await assert.rejects(
      () => finance.approveDeviation('ctr_initech_msa', { track: 'LEGAL' }),
      (err) => err.status === 403 && err.code === 'ROLE_FORBIDDEN'
    );

    // Admin issues fresh scoped key
    const issued = await admin.createApiKey({ label: 'CI Deal Gate Reader', role: 'observer' });
    assert.ok(issued.rawKey.startsWith('ct_obs_'));
    const freshClient = new ContractForgeClient({ baseUrl, apiKey: issued.rawKey });
    const summary = await freshClient.getSummary();
    assert.ok(summary.contractsTotal >= 4);
  } finally {
    await srv.close();
  }
});

test('22. Hardened SSRF Webhook Guard blocks loopback, RFC1918, metadata, IPv6, credentials & numeric/hex/octal IPs', async () => {
  const blockedCases = [
    ['http://127.0.0.1/hook', 'SSRF_PRIVATE_HOST_BLOCKED'],
    ['http://localhost:8080/hook', 'SSRF_PRIVATE_HOST_BLOCKED'],
    ['http://10.0.0.5/hook', 'SSRF_PRIVATE_HOST_BLOCKED'],
    ['http://192.168.1.10/hook', 'SSRF_PRIVATE_HOST_BLOCKED'],
    ['http://169.254.169.254/latest/meta-data/', 'SSRF_METADATA_BLOCKED'],
    ['http://metadata.google.internal/computeMetadata/v1/', 'SSRF_METADATA_BLOCKED'],
    ['http://[::1]/hook', 'SSRF_PRIVATE_HOST_BLOCKED'],
    ['http://[::ffff:127.0.0.1]/hook', 'SSRF_PRIVATE_HOST_BLOCKED'],
    ['http://[::ffff:169.254.169.254]/latest/meta-data/', 'SSRF_METADATA_BLOCKED'],
    ['https://admin:secret@hooks.example.com/clm', 'SSRF_CREDENTIALS_BLOCKED'],
    ['file:///etc/passwd', 'SSRF_PROTOCOL_BLOCKED'],
    ['http://2130706433/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
    ['http://0x7f000001/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
    ['http://0177.0.0.1/hook', 'SSRF_NUMERIC_HOST_BLOCKED']
  ];
  for (const [url, expectedCode] of blockedCases) {
    const check = validateOutboundUrl(url, { allowLocalTestWebhooks: false });
    assert.equal(check.valid, false, `Expected SSRF block for ${url}`);
    assert.equal(check.code, expectedCode, `Expected ${expectedCode} for ${url}, got ${check.code}`);
  }

  const { srv, baseUrl } = await startTestServer({ allowLocalTestWebhooks: false });
  try {
    const { admin } = makeClients(baseUrl, srv.seedInfo.demoKeys);
    await assert.rejects(
      () => admin.registerWebhook({ name: 'Bad Metadata', url: 'http://169.254.169.254/latest' }),
      (err) => err.status === 400 && err.code === 'SSRF_METADATA_BLOCKED'
    );
  } finally {
    await srv.close();
  }
});

test('23. Live Dual-Secret HMAC-SHA256 Webhook Delivery, Rotation (v1 + v0) & Express Middleware', async () => {
  const received = [];
  const sink = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({
        event: req.headers['x-contractforge-event'],
        signature: req.headers['x-contractforge-signature'],
        rawBody: Buffer.concat(chunks).toString('utf8')
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
    });
  });

  await new Promise((r) => sink.listen(0, '127.0.0.1', r));
  const sinkUrl = `http://127.0.0.1:${sink.address().port}/hook`;

  const { srv, baseUrl } = await startTestServer({ allowLocalTestWebhooks: true });
  try {
    const { admin } = makeClients(baseUrl, srv.seedInfo.demoKeys);
    const reg = await admin.registerWebhook({ name: 'Test Sink', url: sinkUrl, events: ['*'] });
    const oldSecret = reg.webhook.secret;

    const rot = await admin.rotateWebhookSecret(reg.webhook.id);
    const newSecret = rot.secret;
    assert.notEqual(newSecret, oldSecret);

    const ping = await admin.testWebhook(reg.webhook.id);
    assert.equal(ping.deliveries[0].status, 'DELIVERED');
    assert.equal(received.length, 1);

    // Dual-secret grace: BOTH new secret (v1) AND old secret (v0) verify cleanly
    const checkNew = verifyWebhookSignature(received[0].rawBody, received[0].signature, newSecret);
    const checkOld = verifyWebhookSignature(received[0].rawBody, received[0].signature, oldSecret);
    assert.equal(checkNew.valid, true);
    assert.equal(checkNew.matchedScheme, 'v1');
    assert.equal(checkOld.valid, true);
    assert.equal(checkOld.matchedScheme, 'v0');

    // Middleware check
    const mw = contractForgeWebhookMiddleware({ secret: newSecret });
    let mwPassed = false;
    mw(
      { headers: { 'x-contractforge-signature': received[0].signature }, rawBody: received[0].rawBody },
      { setHeader() {}, end() {} },
      () => { mwPassed = true; }
    );
    assert.equal(mwPassed, true);

    let mwRejected = 0;
    mw(
      { headers: { 'x-contractforge-signature': 't=1,v1=bad' }, rawBody: received[0].rawBody },
      { setHeader() {}, set statusCode(c) { mwRejected = c; }, end() {} },
      () => {}
    );
    assert.equal(mwRejected, 401);
  } finally {
    await srv.close();
    sink.close();
  }
});

test('24. Live SSE Stream (/api/events) broadcasts contract events in real time', async () => {
  const { srv, baseUrl } = await startTestServer();
  try {
    const { admin } = makeClients(baseUrl, srv.seedInfo.demoKeys);
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/events`, {
      headers: { Authorization: `Bearer ${srv.seedInfo.demoKeys.admin}` },
      signal: controller.signal
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();

    // Read initial connected frame
    const first = await reader.read();
    assert.ok(decoder.decode(first.value).includes('event: connected'));

    // Trigger event
    await admin.createContract({ title: 'SSE Broadcast MSA', counterparty: 'StreamCorp', acvUsd: 10000 });
    const next = await reader.read();
    const chunk = decoder.decode(next.value);
    assert.ok(chunk.includes('event: contract.created'));
    assert.ok(chunk.includes('SSE Broadcast MSA'));
    controller.abort();
  } finally {
    await srv.close();
  }
});

test('25. Prototype-Pollution Defense strips __proto__, constructor & prototype keys', async () => {
  const { srv, baseUrl } = await startTestServer();
  try {
    const res = await fetch(`${baseUrl}/api/contracts`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${srv.seedInfo.demoKeys.admin}`,
        'Content-Type': 'application/json'
      },
      body: '{"title":"Proto Guard MSA","counterparty":"SafeCorp","__proto__":{"polluted":true},"constructor":{"prototype":{"polluted2":true}}}'
    });
    assert.equal(res.status, 201);
    assert.equal(({}).polluted, undefined);
    assert.equal(({}).polluted2, undefined);
  } finally {
    await srv.close();
  }
});

test('26. Formula-Safe Raw UTF-8 BOM (0xEF 0xBB 0xBF) CSV Exports & SDK BOM Preservation', async () => {
  const { srv, baseUrl } = await startTestServer();
  try {
    const { admin } = makeClients(baseUrl, srv.seedInfo.demoKeys);
    await admin.createContract({
      title: '=CMD|\' /C calc\'!A0',
      counterparty: '+SUM(A1:A5)',
      acvUsd: 10000
    });

    // Check raw HTTP wire bytes for UTF-8 BOM
    const rawRes = await fetch(`${baseUrl}/api/exports/contracts.csv`, {
      headers: { Authorization: `Bearer ${srv.seedInfo.demoKeys.admin}` }
    });
    const rawBuf = Buffer.from(await rawRes.arrayBuffer());
    assert.equal(rawBuf[0], 0xef);
    assert.equal(rawBuf[1], 0xbb);
    assert.equal(rawBuf[2], 0xbf);

    // Check SDK preserves UTF-8 BOM character (\uFEFF) and formula neutralization
    const csvText = await admin.exportContractsCsv();
    assert.equal(csvText.charCodeAt(0), 0xfeff);
    assert.ok(csvText.includes(`"'=CMD|' /C calc'!A0"`));
    assert.ok(csvText.includes(`"'+SUM(A1:A5)"`));

    const renCsv = await admin.exportRenewalsCsv();
    const oblCsv = await admin.exportObligationsCsv();
    assert.equal(renCsv.charCodeAt(0), 0xfeff);
    assert.equal(oblCsv.charCodeAt(0), 0xfeff);
  } finally {
    await srv.close();
  }
});

test('27. XSS-Safe Printable A4 Executive Legal Board Pack HTML escapes script tags', async () => {
  const { srv, baseUrl } = await startTestServer();
  try {
    const { admin } = makeClients(baseUrl, srv.seedInfo.demoKeys);
    await admin.createContract({
      title: 'XSS <script>alert("pwn")</script> MSA',
      counterparty: '<img src=x onerror=alert(1)>',
      acvUsd: 15000
    });
    const html = await admin.exportBoardPackHtml();
    assert.ok(html.includes('ContractForge — Executive Legal, Renewal &amp; Obligation Board Pack'));
    assert.equal(html.includes('<script>alert("pwn")</script>'), false);
    assert.equal(html.includes('<img src=x onerror=alert(1)>'), false);
    assert.ok(html.includes('&lt;script&gt;alert(&quot;pwn&quot;)&lt;/script&gt;'));
  } finally {
    await srv.close();
  }
});

test('28. Forensic Compliance Bundle JSON, Prometheus /metrics & Ed25519 Posture Cert', async () => {
  const { srv, baseUrl } = await startTestServer();
  try {
    const { admin } = makeClients(baseUrl, srv.seedInfo.demoKeys);
    const forensic = await admin.exportForensicBundle();
    assert.equal(forensic.product, 'ContractForge');
    assert.equal(forensic.auditVerification.valid, true);
    assert.ok(forensic.contracts.length >= 4);

    const metricsRes = await fetch(`${baseUrl}/metrics`);
    const metrics = await metricsRes.text();
    assert.ok(metrics.includes('contractforge_contracts_total'));
    assert.ok(metrics.includes('contractforge_audit_chain_valid 1'));
  } finally {
    await srv.close();
  }
});

test('29. Tamper-Evident SHA-256 Audit Chain detects post-hoc log tampering', async () => {
  const { srv, baseUrl } = await startTestServer();
  try {
    const { auditor } = makeClients(baseUrl, srv.seedInfo.demoKeys);
    const clean = await auditor.getAudit();
    assert.equal(clean.verification.valid, true);
    assert.ok(clean.verification.count >= 5);

    // Tamper historical audit entry
    srv.store.state.auditLog[1].actor = 'tampered@evil.example';
    const broken = await auditor.getAudit();
    assert.equal(broken.verification.valid, false);
    assert.equal(broken.verification.brokenAtSeq, 2);
  } finally {
    await srv.close();
  }
});

test('30. Official Async CLI (bin/contractforge.js) executes status, analyze-clause, deal-gate (exit 0/2) & audit-verify', async () => {
  const { srv, baseUrl } = await startTestServer();
  try {
    const key = srv.seedInfo.demoKeys.admin;
    const { legal } = makeClients(baseUrl, srv.seedInfo.demoKeys);

    // Fulfill Globex overdue SOC2 so deal-gate returns ALLOW (exit 0)
    const obs = await legal.listObligations({ contractId: 'ctr_globex_msa' });
    const soc2 = obs.items.find((o) => o.category === 'SOC2_REPORT_DELIVERY');
    await legal.fulfillObligation(soc2.id, 'Delivered SOC2 report for CLI gate test');

    const statusOut = await execFileAsync(process.execPath, [CLI_PATH, 'status', '--url', baseUrl, '--key', key]);
    const statusJson = JSON.parse(statusOut.stdout);
    assert.ok(statusJson.contractsTotal >= 4);

    const allowOut = await execFileAsync(process.execPath, [
      CLI_PATH, 'deal-gate', '--url', baseUrl, '--key', key, '--contract', 'ctr_globex_msa', '--require-executed'
    ]);
    assert.equal(JSON.parse(allowOut.stdout).decision, 'ALLOW');

    // High-risk unexecuted Initech deal -> CLI must exit with code 2
    let blockCode = 0;
    try {
      await execFileAsync(process.execPath, [
        CLI_PATH, 'deal-gate', '--url', baseUrl, '--key', key, '--contract', 'ctr_initech_msa', '--require-executed'
      ]);
    } catch (err) {
      blockCode = err.code;
      assert.equal(JSON.parse(err.stdout).decision, 'BLOCK');
    }
    assert.equal(blockCode, 2);

    const auditOut = await execFileAsync(process.execPath, [CLI_PATH, 'audit-verify', '--url', baseUrl, '--key', key]);
    assert.equal(JSON.parse(auditOut.stdout).valid, true);
  } finally {
    await srv.close();
  }
});

test('31. Atomic Disk Persistence Reload preserves contracts, vault decryption, JWKS & audit chain', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'contractforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');

  let savedContractId;
  let savedVaultId;
  let savedCertToken;

  const first = await startTestServer({ dataFile });
  try {
    const { admin } = makeClients(first.baseUrl, first.srv.seedInfo.demoKeys);
    const created = await admin.createContract({
      title: 'Persistent Enterprise MSA',
      counterparty: 'Durability Inc.',
      acvUsd: 88000,
      bodyText: '12 months fees cap. Net 30.'
    });
    savedContractId = created.contract.id;
    const vdoc = await admin.storeVaultDocument({
      contractId: savedContractId,
      title: 'Persistent Addendum',
      docType: 'side_letter',
      content: 'Survives restart intact.'
    });
    savedVaultId = vdoc.document.id;
    const posture = await admin.certifyPosture();
    savedCertToken = posture.certificate.token;
  } finally {
    await first.srv.close();
  }

  const second = await startTestServer({ dataFile, seedDemo: false });
  try {
    const adminKey = 'ct_adm_demo_master_key_00000000000000000001';
    const admin = new ContractForgeClient({ baseUrl: second.baseUrl, apiKey: adminKey });
    const loaded = await admin.getContract(savedContractId);
    assert.equal(loaded.contract.title, 'Persistent Enterprise MSA');

    const revealed = await admin.revealVaultDocument(savedVaultId, 'Post-restart verification');
    assert.equal(revealed.document.content, 'Survives restart intact.');

    const jwks = await admin.getJwks();
    assert.equal(verifyPostureCertOffline(savedCertToken, jwks).valid, true);

    const audit = await admin.getAudit();
    assert.equal(audit.verification.valid, true);
  } finally {
    await second.srv.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('32. Frontend Studio, Counterparty Portal, Shadow-DOM Widget & Strict CSP Hygiene Audit', async () => {
  const { srv, baseUrl } = await startTestServer();
  try {
    for (const route of ['/', '/portal']) {
      const res = await fetch(`${baseUrl}${route}`);
      assert.equal(res.status, 200);
      const csp = res.headers.get('content-security-policy') || '';
      assert.ok(csp.includes("script-src 'self'"), `Missing strict script-src CSP on ${route}`);
      assert.ok(csp.includes("style-src 'self'"), `Missing strict style-src CSP on ${route}`);
      const html = await res.text();
      // Zero inline scripts, zero inline event handlers, zero inline style attributes
      assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), false, `Inline <script> detected on ${route}`);
      assert.equal(/\son[a-z]+\s*=/i.test(html), false, `Inline event handler detected on ${route}`);
      assert.equal(/\sstyle\s*=/i.test(html), false, `Inline style attribute detected on ${route}`);
    }

    const widgetRes = await fetch(`${baseUrl}/widget.js`);
    assert.equal(widgetRes.status, 200);
    const widgetJs = await widgetRes.text();
    assert.ok(widgetJs.includes('attachShadow'));

    const postureRes = await fetch(`${baseUrl}/api/public/posture`);
    assert.equal(postureRes.status, 200);
    const posture = await postureRes.json();
    assert.equal(posture.auditChainVerified, true);

    // Ensure all static assets exist
    for (const file of ['index.html', 'app.js', 'portal.html', 'portal.js', 'widget.js', 'styles.css']) {
      assert.equal(fs.existsSync(path.join(PUBLIC_DIR, file)), true, `Missing public/${file}`);
    }
  } finally {
    await srv.close();
  }
});
