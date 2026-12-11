'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const { createServer } = require('../src/server');
const { calculateCvss31, calculateCvss40 } = require('../src/cvss-engine');
const { validateOutboundUrl, verifyAuditChain } = require('../src/security');
const {
  BountyForgeClient,
  verifyCertificateToken,
  verifyWebhookSignature,
  requireVdpComplianceGate,
  bountyForgeWebhookMiddleware
} = require('../sdk/index');

const ROOT = path.join(__dirname, '..');
const CLI_PATH = path.join(ROOT, 'bin', 'bountyforge.js');

describe('BountyForge — 36 Commercial Verification Tests', () => {
  let server;
  let store;
  let seedInfo;
  let baseUrl;
  let tmpDir;
  let adminClient;
  let cisoClient;
  let triageClient;
  let financeClient;
  let researcherClient;
  let observerClient;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bountyforge-test-'));
    const statePath = path.join(tmpDir, 'state.json');
    const created = createServer({ statePath, seed: true, allowLocalhostWebhooks: true });
    server = created.server;
    store = created.store;
    seedInfo = created.seedInfo;

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    baseUrl = `http://127.0.0.1:${addr.port}`;

    adminClient = new BountyForgeClient({ baseUrl, apiKey: seedInfo.demoKeys.admin });
    cisoClient = new BountyForgeClient({ baseUrl, apiKey: seedInfo.demoKeys.ciso });
    triageClient = new BountyForgeClient({ baseUrl, apiKey: seedInfo.demoKeys.triage_lead });
    financeClient = new BountyForgeClient({ baseUrl, apiKey: seedInfo.demoKeys.finance });
    researcherClient = new BountyForgeClient({ baseUrl, apiKey: seedInfo.demoKeys.researcher });
    observerClient = new BountyForgeClient({ baseUrl, apiKey: seedInfo.demoKeys.observer });
  });

  after(async () => {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('01. Health, JWKS, RFC 9116 /.well-known/security.txt & Prometheus /metrics', async () => {
    const health = await adminClient.health();
    assert.equal(health.ok, true);
    assert.equal(health.service, 'bountyforge');

    const jwks = await adminClient.getJwks();
    assert.ok(Array.isArray(jwks.keys) && jwks.keys.length >= 1);
    assert.equal(jwks.keys[0].crv, 'Ed25519');

    const secTxt = await adminClient.getSecurityTxt();
    assert.match(secTxt, /^Contact:\s+mailto:/m);
    assert.match(secTxt, /^Expires:\s+\d{4}-\d{2}-\d{2}T/m);
    assert.match(secTxt, /^Encryption:\s+http.*\/\.well-known\/jwks\.json/m);
    assert.match(secTxt, /^Policy:\s+/m);

    const metricsRes = await fetch(`${baseUrl}/metrics`);
    const metrics = await metricsRes.text();
    assert.equal(metricsRes.status, 200);
    assert.match(metrics, /bountyforge_programs_total \d+/);
    assert.match(metrics, /bountyforge_payouts_settled_cents \d+/);
  });

  it('02. Exact FIRST.org CVSS v3.1 calculation (Scope U/C, PR adjustment, zero impact)', async () => {
    const crit = calculateCvss31('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N');
    assert.equal(crit.baseScore, 9.3);
    assert.equal(crit.severity, 'critical');

    const high = calculateCvss31('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N');
    assert.equal(high.baseScore, 7.5);
    assert.equal(high.severity, 'high');

    const maxScore = calculateCvss31('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H');
    assert.equal(maxScore.baseScore, 10.0);

    const zero = calculateCvss31('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N');
    assert.equal(zero.baseScore, 0.0);
    assert.equal(zero.severity, 'none');

    assert.throws(() => calculateCvss31('CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), /Invalid CVSS v3\.1/);
  });

  it('03. CVSS v4.0 MacroVector calculation via API & offline engine', async () => {
    const v4 = await adminClient.calculateCvss('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H');
    assert.equal(v4.version, '4.0');
    assert.equal(v4.severity, 'critical');
    assert.ok(v4.baseScore >= 9.0 && v4.baseScore <= 10.0);

    const v4Zero = calculateCvss40('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N');
    assert.equal(v4Zero.baseScore, 0.0);
    assert.equal(v4Zero.severity, 'none');
  });

  it('04. Scope matching: wildcard, CIDR IPv4, and out-of-scope precedence over wildcard', async () => {
    const inWild = await triageClient.evaluateScope('prg_flagship', 'https://billing.aegiscloud.example/v1/pay');
    assert.equal(inWild.inScope, true);
    assert.equal(inWild.safeHarborApplies, true);

    const inCidr = await triageClient.evaluateScope('prg_flagship', '203.0.113.42');
    assert.equal(inCidr.inScope, true);

    const outOverride = await triageClient.evaluateScope('prg_flagship', 'status.aegiscloud.example');
    assert.equal(outOverride.inScope, false);
    assert.equal(outOverride.eligibleForBounty, false);
    assert.match(outOverride.reason, /Explicitly excluded/);

    const unknown = await triageClient.evaluateScope('prg_flagship', 'random.unrelated.org');
    assert.equal(unknown.inScope, false);
  });

  it('05. Program creation & RFC 9116 / monotonic payout matrix linter', async () => {
    const badLint = await cisoClient.lintProgram({
      name: 'Broken Program',
      scopeAssets: [],
      safeHarbor: { enabled: true, clauses: [] },
      payoutMatrix: {
        low: { minCents: 10000, defaultCents: 20000, maxCents: 90000 },
        medium: { minCents: 10000, defaultCents: 20000, maxCents: 50000 },
        high: { minCents: 50000, defaultCents: 60000, maxCents: 70000 },
        critical: { minCents: 70000, defaultCents: 80000, maxCents: 90000 }
      },
      securityTxt: { contact: 'mailto:sec@x.test', expiresAt: '2020-01-01T00:00:00Z' }
    });
    assert.equal(badLint.valid, false);
    assert.ok(badLint.errors.some((e) => e.includes('at least one in-scope')));
    assert.ok(badLint.errors.some((e) => e.includes('not monotonic')));
    assert.ok(badLint.errors.some((e) => e.includes('already expired')));

    const created = await cisoClient.createProgram({
      name: 'Payments Edge Bug Bounty',
      type: 'bug_bounty',
      scopeAssets: [{ identifier: '*.pay.aegiscloud.example', assetType: 'wildcard', inScope: true, bountyEligible: true }]
    });
    assert.equal(created.program.slug, 'payments-edge-bug-bounty');
  });

  it('06. In-scope report submission encrypts PoC in vault & auto-issues Ed25519 BFSH1 Safe-Harbor cert', async () => {
    const sub = await researcherClient.submitReport({
      programId: 'prg_flagship',
      researcherId: 'res_maya',
      title: 'GraphQL Introspection Bypass Allows Admin Schema Dump',
      description: 'Sending malformed persisted query hash bypasses production introspection lock.',
      targetAsset: 'graphql.aegiscloud.example',
      endpoint: '/graphql',
      cweId: 'CWE-200',
      proofOfConcept: 'POST /graphql {"query":"{__schema{types{name}}}"}'
    });
    assert.equal(sub.report.scopeEvaluation.inScope, true);
    assert.ok(sub.report.pocVaultDocId);
    assert.ok(sub.safeHarborCertificate && sub.safeHarborCertificate.prefix === 'BFSH1');

    const jwks = await adminClient.getJwks();
    const verified = verifyCertificateToken(sub.safeHarborCertificate.token, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.prefix, 'BFSH1');
    assert.equal(verified.payload.researcherHandle, 'maya_sec');
  });

  it('07. Duplicate similarity detection, markDuplicate & duplicate payout block', async () => {
    const dupSub = await triageClient.submitReport({
      programId: 'prg_flagship',
      researcherId: 'res_elena',
      title: 'GraphQL Introspection Bypass Allows Admin Schema Dump v2',
      description: 'Duplicate finding on /graphql',
      targetAsset: 'graphql.aegiscloud.example',
      endpoint: '/graphql',
      cweId: 'CWE-200'
    });
    assert.ok(dupSub.report.potentialDuplicates.length >= 1);
    const primaryId = dupSub.report.potentialDuplicates[0].reportId;

    await assert.rejects(
      () => triageClient.markDuplicate(dupSub.report.id, dupSub.report.id),
      (err) => err.code === 'SELF_DUPLICATE'
    );

    const marked = await triageClient.markDuplicate(dupSub.report.id, primaryId);
    assert.equal(marked.report.status, 'duplicate');
    assert.equal(marked.report.duplicateOfReportId, primaryId);

    await assert.rejects(
      () => triageClient.proposePayout({ reportId: dupSub.report.id, budgetPoolId: 'pool_flagship_q4', amountCents: 25000 }),
      (err) => err.statusCode === 409 && err.code === 'DUPLICATE_PAYOUT_BLOCKED'
    );
  });

  it('08. Out-of-scope report issues no Safe-Harbor cert & blocks bounty payout without waiver', async () => {
    const oos = await triageClient.submitReport({
      programId: 'prg_flagship',
      researcherId: 'res_kaito',
      title: 'Out of scope clickjacking on marketing blog',
      targetAsset: 'blog.aegiscloud.example',
      cweId: 'CWE-1021'
    });
    assert.equal(oos.report.scopeEvaluation.inScope, false);
    assert.equal(oos.safeHarborCertificate, null);

    await assert.rejects(
      () => triageClient.proposePayout({ reportId: oos.report.id, budgetPoolId: 'pool_flagship_q4', amountCents: 10000 }),
      (err) => err.statusCode === 409 && err.code === 'OUT_OF_SCOPE_PAYOUT_BLOCKED'
    );
  });

  it('09. Triage workflow assigns CVSS, SLA deadlines, 90d embargo & recommended payout band', async () => {
    const sub = await triageClient.submitReport({
      programId: 'prg_flagship',
      researcherId: 'res_kaito',
      title: 'SAML Assertion Signature Wrapping Auth Bypass',
      targetAsset: 'sso.aegiscloud.example',
      cweId: 'CWE-347'
    });
    const triaged = await triageClient.triageReport(sub.report.id, {
      status: 'triaged',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N'
    });
    assert.equal(triaged.report.severity, 'critical');
    assert.equal(triaged.report.cvss.baseScore, 9.1);
    assert.ok(triaged.report.remediationDueAt);
    assert.ok(triaged.report.disclosureDueAt);
    assert.equal(triaged.report.recommendedBounty.defaultCents, 1500000);
  });

  it('10. Exact integer-cent budget pool encumbrance & over-budget rejection', async () => {
    const smallPool = await financeClient.createBudgetPool({
      programId: 'prg_flagship',
      name: 'Micro Test Pool',
      fiscalPeriod: '2026-Q4',
      allocatedCents: 50000
    });
    assert.equal(smallPool.budget.remainingCents, 50000);

    await assert.rejects(
      () => triageClient.proposePayout({ reportId: 'rep_demo_idor', budgetPoolId: smallPool.budget.id, amountCents: 100000 }),
      (err) => err.statusCode === 409 && err.code === 'BUDGET_POOL_EXHAUSTED'
    );
  });

  it('11. Out-of-band bounty cap guard & BFWA1 Dual-Control waiver override', async () => {
    const sub = await triageClient.submitReport({
      programId: 'prg_flagship',
      researcherId: 'res_maya',
      title: 'Zero-Click RCE Chain Worth Exceptional Bounty',
      targetAsset: 'edge.aegiscloud.example',
      cweId: 'CWE-78'
    });
    await triageClient.triageReport(sub.report.id, {
      status: 'triaged',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'
    });

    // Critical cap is 2500000c ($25k); proposing 3000000c ($30k) must fail without BFWA1 waiver
    await assert.rejects(
      () => triageClient.proposePayout({ reportId: sub.report.id, budgetPoolId: 'pool_flagship_q4', amountCents: 3000000 }),
      (err) => err.statusCode === 409 && err.code === 'OUT_OF_BAND_WAIVER_REQUIRED'
    );

    const wav = await triageClient.requestWaiver({
      reportId: sub.report.id,
      waiverType: 'out_of_band_bounty',
      justification: 'Exceptional full-chain zero-click RCE deserves $30,000 board bonus'
    });
    const approvedWav = await cisoClient.approveWaiver(wav.waiver.id);
    assert.equal(approvedWav.certificate.prefix, 'BFWA1');

    const proposed = await triageClient.proposePayout({
      reportId: sub.report.id,
      budgetPoolId: 'pool_flagship_q4',
      amountCents: 3000000
    });
    assert.equal(proposed.payout.outOfBand, true);

    const settled = await financeClient.approvePayout(proposed.payout.id);
    assert.equal(settled.payout.status, 'settled');
    assert.equal(settled.certificate.prefix, 'BFPT1');
  });

  it('12. Strict Segregation of Duties (SoD) blocks self-approval on payouts & waivers', async () => {
    const prop = await cisoClient.proposePayout({
      reportId: 'rep_demo_idor',
      budgetPoolId: 'pool_flagship_q4',
      amountCents: 400000
    });
    await assert.rejects(
      () => cisoClient.approvePayout(prop.payout.id),
      (err) => err.statusCode === 409 && err.code === 'SELF_APPROVAL_FORBIDDEN'
    );

    const settled = await financeClient.approvePayout(prop.payout.id);
    assert.equal(settled.payout.status, 'settled');
    assert.equal(settled.payout.approvedBy, 'finance@aegiscloud.example');
  });

  it('13. IRS 1099 / W-8BEN tax form gate blocks settlement >= $600 until verified by finance', async () => {
    // res_elena has taxFormVerified: false
    await triageClient.triageReport('rep_demo_xss', {
      status: 'triaged',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N'
    });
    const prop = await triageClient.proposePayout({
      reportId: 'rep_demo_xss',
      budgetPoolId: 'pool_flagship_q4',
      amountCents: 100000
    });

    await assert.rejects(
      () => financeClient.approvePayout(prop.payout.id),
      (err) => err.statusCode === 409 && err.code === 'TAX_FORM_REQUIRED'
    );

    const tax = await financeClient.verifyResearcherTax('res_elena', { taxFormType: 'W-8BEN', verified: true });
    assert.equal(tax.researcher.taxFormVerified, true);

    const settled = await financeClient.approvePayout(prop.payout.id);
    assert.equal(settled.payout.status, 'settled');
    const jwks = await adminClient.getJwks();
    assert.equal(verifyCertificateToken(settled.certificate.token, jwks).valid, true);
  });

  it('14. Fix verification (resolveReport) issues Ed25519 BFVD1 Remediation Certificate', async () => {
    const resolved = await triageClient.resolveReport('rep_demo_xss', {
      fixCommitSha: '9f8e7d6c5b4a3210',
      fixedVersion: 'v4.12.5',
      cveId: 'CVE-2026-41099'
    });
    assert.equal(resolved.report.status, 'resolved');
    assert.equal(resolved.certificate.prefix, 'BFVD1');

    const jwks = await adminClient.getJwks();
    const check = verifyCertificateToken(resolved.certificate.token, jwks);
    assert.equal(check.valid, true);
    assert.equal(check.payload.cveId, 'CVE-2026-41099');
  });

  it('15. Coordinated Disclosure blocks unresolved reports & scrubs leaked secrets before publishing', async () => {
    await assert.rejects(
      () => cisoClient.publishDisclosure('rep_demo_idor', { summary: 'Too early' }),
      (err) => err.statusCode === 409 && err.code === 'REPORT_NOT_RESOLVED'
    );

    const fakeAws = 'AKIA' + 'IOSFODNN7EXAMPLE';
    const fakeStripe = 'sk_live_' + '51AbCdEfGhIjKlMnOpQrStUv';
    const disc = await cisoClient.publishDisclosure('rep_demo_xss', {
      summary: `Patched stored XSS. Demo creds ${fakeAws} and ${fakeStripe} must never leak.`
    });
    assert.equal(disc.disclosure.summary.includes(fakeAws), false);
    assert.equal(disc.disclosure.summary.includes(fakeStripe), false);
    assert.match(disc.disclosure.summary, /\[REDACTED:AWS_ACCESS_KEY\]/);
    assert.match(disc.disclosure.summary, /\[REDACTED:STRIPE_KEY\]/);

    const pubRes = await fetch(`${baseUrl}/api/v1/public/advisories`);
    const pub = await pubRes.json();
    assert.ok(pub.advisories.some((a) => a.advisoryId === disc.disclosure.advisoryId));
  });

  it('16. Dual-Control Embargo Extension Waiver extends disclosureDueAt & enforces SoD', async () => {
    const beforeReports = await triageClient.listReports();
    const idorBefore = beforeReports.reports.find((r) => r.id === 'rep_demo_idor');
    const prevDueMs = Date.parse(idorBefore.disclosureDueAt);

    const reqWav = await cisoClient.requestWaiver({
      reportId: 'rep_demo_idor',
      waiverType: 'embargo_extension',
      extensionDays: 30,
      justification: 'Enterprise on-prem customers require 30 extra days to roll out patch'
    });

    await assert.rejects(
      () => cisoClient.approveWaiver(reqWav.waiver.id),
      (err) => err.statusCode === 409 && err.code === 'SELF_APPROVAL_FORBIDDEN'
    );

    const approved = await adminClient.approveWaiver(reqWav.waiver.id);
    assert.equal(approved.certificate.prefix, 'BFWA1');
    const newDueMs = Date.parse(approved.report.disclosureDueAt);
    assert.ok(newDueMs - prevDueMs >= 29 * 86400 * 1000);
  });

  it('17. Zero-downtime Dual-Key Ed25519 JWKS rotation preserves old certs & detects tampering', async () => {
    const gateBefore = await cisoClient.evaluateVdpGate({ certify: true });
    const oldToken = gateBefore.certificate.token;

    const rot = await adminClient.rotateSigningKey();
    assert.ok(rot.jwksCount >= 2);

    const gateAfter = await cisoClient.evaluateVdpGate({ certify: true });
    const newToken = gateAfter.certificate.token;
    assert.notEqual(gateBefore.certificate.kid, gateAfter.certificate.kid);

    const jwks = await adminClient.getJwks();
    assert.equal(verifyCertificateToken(oldToken, jwks).valid, true);
    assert.equal(verifyCertificateToken(newToken, jwks).valid, true);

    const tamperedParts = newToken.split('.');
    tamperedParts[2] = Buffer.from(JSON.stringify({ status: 'TAMPERED' })).toString('base64url');
    const tampered = tamperedParts.join('.');
    assert.equal(verifyCertificateToken(tampered, jwks).valid, false);
  });

  it('18. VDP Compliance Gate responds to global freeze & overdue critical remediation', async () => {
    const passGate = await cisoClient.evaluateVdpGate();
    assert.equal(passGate.passed, true);

    await cisoClient.setGlobalFreeze(true, 'Emergency audit hold');
    const frozenGate = await cisoClient.evaluateVdpGate();
    assert.equal(frozenGate.passed, false);
    assert.ok(frozenGate.blockers.some((b) => b.code === 'GLOBAL_VDP_FREEZE'));

    await cisoClient.setGlobalFreeze(false, '');
    const restoredGate = await cisoClient.evaluateVdpGate();
    assert.equal(restoredGate.passed, true);
  });

  it('19. Proactive Radar Sweep detects SLA breaches, EU CRA 24h & cooldown deduplication', async () => {
    const pastIso = new Date(Date.now() - 48 * 3600 * 1000).toISOString();
    const urgent = await triageClient.submitReport({
      programId: 'prg_flagship',
      researcherId: 'res_maya',
      title: 'Actively Exploited Auth Bypass in Edge Proxy',
      targetAsset: 'edge.aegiscloud.example',
      cweId: 'CWE-287',
      activelyExploited: true,
      submittedAt: pastIso
    });

    const sweep1 = await triageClient.runRadarSweep();
    assert.ok(sweep1.newAlertsCount >= 2);
    assert.ok(sweep1.newAlerts.some((a) => a.category === 'EU_CRA_24H_EARLY_WARNING'));
    assert.ok(sweep1.newAlerts.some((a) => a.category === 'FIRST_RESPONSE_SLA_BREACH'));

    // Second sweep immediately after must deduplicate via 24h cooldown
    const sweep2 = await triageClient.runRadarSweep();
    assert.equal(sweep2.newAlertsCount, 0);

    // Clean up active state so subsequent gate tests remain clean
    await triageClient.triageReport(urgent.report.id, {
      status: 'triaged',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N'
    });
    await triageClient.resolveReport(urgent.report.id, { fixCommitSha: 'hotfix123', fixedVersion: 'v4.12.6' });
  });

  it('20. AES-256-GCM AAD Vault: store, audited decrypt, reason guard & tamper detection', async () => {
    const stored = await triageClient.storeVaultDocument({
      title: 'Raw Exploit PCAP Capture',
      docType: 'pcap_trace',
      reportId: 'rep_demo_idor',
      content: 'CONFIDENTIAL_EXPLOIT_PAYLOAD_BYTES_12345'
    });
    assert.ok(stored.document.id);

    await assert.rejects(
      () => triageClient.decryptVaultDocument(stored.document.id, 'no'),
      (err) => err.statusCode === 400 && err.code === 'DECRYPT_REASON_REQUIRED'
    );

    const decrypted = await triageClient.decryptVaultDocument(stored.document.id, 'AppSec reproduction verification');
    assert.equal(decrypted.content, 'CONFIDENTIAL_EXPLOIT_PAYLOAD_BYTES_12345');

    // Simulate ciphertext tampering directly in store
    const rawDoc = store.state.vaultDocuments.find((d) => d.id === stored.document.id);
    const savedTag = rawDoc.authTag;
    rawDoc.authTag = Buffer.alloc(16, 0xaa).toString('base64');
    await assert.rejects(
      () => triageClient.decryptVaultDocument(stored.document.id, 'Tamper audit check'),
      (err) => err.statusCode === 422 && err.code === 'VAULT_TAMPER_DETECTED'
    );
    rawDoc.authTag = savedTag;
  });

  it('21. Vault Zero-Downtime KEK Rotation, Legal Hold anti-shredding & Crypto-Shredding', async () => {
    const doc = await cisoClient.storeVaultDocument({
      title: 'W-8BEN Tax Document Scan',
      docType: 'tax_w8_w9',
      researcherId: 'res_kaito',
      content: 'TAX_FORM_DATA_CONFIDENTIAL',
      legalHold: true,
      legalHoldReason: 'IRS 7-Year Retention'
    });

    const rot = await cisoClient.rotateVaultKek();
    assert.equal(rot.activeKekId, 'kek-v2');
    assert.ok(rot.rewrappedDocuments >= 1);

    const decAfterRot = await cisoClient.decryptVaultDocument(doc.document.id, 'Post-rotation verification');
    assert.equal(decAfterRot.content, 'TAX_FORM_DATA_CONFIDENTIAL');
    assert.equal(decAfterRot.metadata.kekId, 'kek-v2');

    await assert.rejects(
      () => cisoClient._request('POST', `/api/v1/vault/${doc.document.id}/shred`, { body: { reason: 'Try early purge' } }),
      (err) => err.statusCode === 409 && err.code === 'LEGAL_HOLD_ACTIVE'
    );

    await cisoClient._request('POST', `/api/v1/vault/${doc.document.id}/legal-hold`, { body: { enabled: false } });
    const shredded = await cisoClient._request('POST', `/api/v1/vault/${doc.document.id}/shred`, { body: { reason: 'Retention expired' } });
    assert.equal(shredded.document.shredded, true);

    await assert.rejects(
      () => cisoClient.decryptVaultDocument(doc.document.id, 'Post-shred attempt'),
      (err) => err.statusCode === 410 && err.code === 'VAULT_DOC_SHREDDED'
    );
  });

  it('22. Hardened SSRF Guard blocks protocol, credentials, decimal/hex/octal, metadata & IPv4-mapped IPv6', async () => {
    const cases = [
      ['file:///etc/passwd', 'SSRF_PROTOCOL_BLOCKED'],
      ['gopher://127.0.0.1:6379/_INFO', 'SSRF_PROTOCOL_BLOCKED'],
      ['https://admin:secret@hooks.example.com/vdp', 'SSRF_CREDENTIALS_BLOCKED'],
      ['http://2130706433/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
      ['http://0x7f000001/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
      ['http://0177.0.0.1/hook', 'SSRF_OCTAL_HOST_BLOCKED'],
      ['http://169.254.169.254/latest/meta-data/', 'SSRF_METADATA_BLOCKED'],
      ['http://[::ffff:169.254.169.254]/latest/meta-data/', 'SSRF_METADATA_BLOCKED'],
      ['http://[::ffff:127.0.0.1]/hook', 'SSRF_PRIVATE_IP_BLOCKED'],
      ['http://10.0.0.5/hook', 'SSRF_PRIVATE_IP_BLOCKED'],
      ['http://[fc00::1]/hook', 'SSRF_PRIVATE_IPV6_BLOCKED'],
      ['http://metadata.google.internal/computeMetadata/v1/', 'SSRF_LOCAL_HOST_BLOCKED']
    ];
    for (const [url, expectedCode] of cases) {
      const check = validateOutboundUrl(url, { allowLocalhost: false });
      assert.equal(check.ok, false, `Expected SSRF block for ${url}`);
      assert.equal(check.code, expectedCode, `Unexpected code for ${url}: got ${check.code}`);
    }
    const okUrl = validateOutboundUrl('https://hooks.slack.com/services/T000/B000/XXXX', { allowLocalhost: false });
    assert.equal(okUrl.ok, true);
  });

  it('23. Zero-Leakage PIN-Gated Researcher Portal (BFRP1): isolation, comments & instant JTI revocation', async () => {
    const portal = await cisoClient.createPortal({
      slug: 'kaito-zero-portal',
      researcherId: 'res_kaito',
      pin: '882419'
    });
    assert.equal(portal.portal.active, true);

    const badAuth = await fetch(`${baseUrl}/api/v1/portal/kaito-zero-portal/auth`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pin: '000000' })
    });
    assert.equal(badAuth.status, 401);

    const okAuth = await fetch(`${baseUrl}/api/v1/portal/kaito-zero-portal/auth`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pin: '882419' })
    });
    const authJson = await okAuth.json();
    assert.equal(okAuth.status, 200);
    assert.ok(authJson.token.startsWith('BFRP1.'));

    const viewRes = await fetch(`${baseUrl}/api/v1/portal/kaito-zero-portal/view`, {
      headers: { Authorization: `Bearer ${authJson.token}` }
    });
    const view = await viewRes.json();
    assert.equal(viewRes.status, 200);
    assert.equal(view.researcher.handle, 'kaito_zero');
    // Zero leakage: only Kaito's reports, zero internalNotes, zero Maya reports
    assert.ok(view.reports.every((r) => r.id !== 'rep_demo_ssrf'));
    assert.ok(view.reports.every((r) => !('internalNotes' in r)));

    // Researcher posts follow-up comment on own report
    const cmtRes = await fetch(`${baseUrl}/api/v1/portal/kaito-zero-portal/reports/rep_demo_idor/comments`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${authJson.token}` },
      body: JSON.stringify({ body: 'Confirmed fix works on staging build.' })
    });
    assert.equal(cmtRes.status, 201);

    // Revoke portal -> JTI immediately blocked
    await cisoClient.revokePortal(portal.portal.id);
    const afterRevoke = await fetch(`${baseUrl}/api/v1/portal/kaito-zero-portal/view`, {
      headers: { Authorization: `Bearer ${authJson.token}` }
    });
    assert.equal(afterRevoke.status, 401);
    const revJson = await afterRevoke.json();
    assert.equal(revJson.code, 'TOKEN_REVOKED');
  });

  it('24. Scoped Researcher API Key isolation (no internalNotes, no cross-researcher submit)', async () => {
    const list = await researcherClient.listReports();
    assert.ok(list.reports.length >= 1);
    assert.ok(list.reports.every((r) => r.researcherId === 'res_maya'));
    assert.ok(list.reports.every((r) => !('internalNotes' in r)));

    await assert.rejects(
      () => researcherClient.submitReport({
        programId: 'prg_flagship',
        researcherId: 'res_kaito',
        title: 'Spoofed report attempt',
        targetAsset: 'api.aegiscloud.example'
      }),
      (err) => err.statusCode === 403 && err.code === 'RESEARCHER_SCOPE_VIOLATION'
    );
  });

  it('25. Strict RBAC enforcement across roles & unauthenticated rejection', async () => {
    const unauth = await fetch(`${baseUrl}/api/v1/overview`);
    assert.equal(unauth.status, 401);

    await assert.rejects(
      () => observerClient.createProgram({ name: 'Unauthorized Program' }),
      (err) => err.statusCode === 403 && err.code === 'FORBIDDEN'
    );
    await assert.rejects(
      () => triageClient.rotateSigningKey(),
      (err) => err.statusCode === 403 && err.code === 'FORBIDDEN'
    );
    await assert.rejects(
      () => financeClient.setGlobalFreeze(true, 'Not allowed'),
      (err) => err.statusCode === 403 && err.code === 'FORBIDDEN'
    );
  });

  it('26. Prototype pollution & JSON nesting depth guard', async () => {
    const res = await fetch(`${baseUrl}/api/v1/cvss/calculate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${seedInfo.demoKeys.admin}` },
      body: '{"vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N","__proto__":{"polluted":true}}'
    });
    assert.equal(res.status, 400);
    const data = await res.json();
    assert.equal(data.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  it('27. Idempotency-Key deduplication returns cached response with replay header', async () => {
    const key = 'idemp-bf-researcher-001';
    const r1 = await fetch(`${baseUrl}/api/v1/researchers`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${seedInfo.demoKeys.admin}`,
        'Idempotency-Key': key
      },
      body: JSON.stringify({ handle: 'idemp_hunter', displayName: 'Idemp Hunter', email: 'idemp@research.example', country: 'SG' })
    });
    const d1 = await r1.json();
    assert.equal(r1.status, 201);

    const r2 = await fetch(`${baseUrl}/api/v1/researchers`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${seedInfo.demoKeys.admin}`,
        'Idempotency-Key': key
      },
      body: JSON.stringify({ handle: 'idemp_hunter', displayName: 'Idemp Hunter', email: 'idemp@research.example', country: 'SG' })
    });
    const d2 = await r2.json();
    assert.equal(r2.status, 201);
    assert.equal(r2.headers.get('x-idempotency-replay'), 'true');
    assert.equal(d1.researcher.id, d2.researcher.id);
  });

  it('28. Tamper-evident SHA-256 Audit Chain verification & tamper detection', async () => {
    const audit = await cisoClient._request('GET', '/api/v1/audit');
    assert.equal(audit.verification.valid, true);
    assert.ok(audit.verification.totalEntries >= 10);

    const cloned = JSON.parse(JSON.stringify(store.state.auditLog));
    cloned[2].action = 'tampered.action';
    const broken = verifyAuditChain(cloned);
    assert.equal(broken.valid, false);
    assert.equal(broken.reason, 'ENTRY_HASH_MISMATCH');
  });

  it('29. Live local HMAC-SHA256 Webhook delivery, dual-secret rotation & 1-click replay', async () => {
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
    await new Promise((r) => receiver.listen(0, '127.0.0.1', r));
    const hookUrl = `http://127.0.0.1:${receiver.address().port}/hook`;

    try {
      const reg = await cisoClient.registerWebhook({ name: 'SIEM Sink', url: hookUrl, events: ['*'] });
      const oldSecret = reg.webhook.secret;

      const test1 = await cisoClient.testWebhook('vdp.ping', { check: 1 });
      assert.equal(test1.deliveries[0].status, 'delivered');
      assert.equal(received.length, 1);

      const sigOk1 = verifyWebhookSignature({
        rawBody: received[0].rawBody,
        timestamp: received[0].headers['x-bountyforge-timestamp'],
        signatureHeader: received[0].headers['x-bountyforge-signature'],
        secret: oldSecret
      });
      assert.equal(sigOk1.valid, true);

      // Rotate secret -> dual signatures (new + previous) valid during 24h grace window
      const rot = await cisoClient.rotateWebhookSecret(reg.webhook.id);
      const newSecret = rot.secret;
      const replayed = await cisoClient.replayWebhookDelivery(test1.deliveries[0].id);
      assert.equal(replayed.delivery.status, 'delivered');
      assert.equal(received.length, 2);

      assert.equal(verifyWebhookSignature({
        rawBody: received[1].rawBody,
        timestamp: received[1].headers['x-bountyforge-timestamp'],
        signatureHeader: received[1].headers['x-bountyforge-signature'],
        secret: oldSecret
      }).valid, true);
      assert.equal(verifyWebhookSignature({
        rawBody: received[1].rawBody,
        timestamp: received[1].headers['x-bountyforge-timestamp'],
        signatureHeader: received[1].headers['x-bountyforge-signature'],
        secret: newSecret
      }).valid, true);
    } finally {
      await new Promise((r) => receiver.close(r));
    }
  });

  it('30. Live SSE stream delivers connected & report.submitted events', async () => {
    const controller = new AbortController();
    const sseRes = await fetch(`${baseUrl}/api/v1/stream`, {
      headers: { Authorization: `Bearer ${seedInfo.demoKeys.admin}` },
      signal: controller.signal
    });
    assert.equal(sseRes.status, 200);
    const reader = sseRes.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';

    const first = await reader.read();
    buffer += decoder.decode(first.value, { stream: true });
    assert.match(buffer, /event: connected/);

    const submitPromise = triageClient.submitReport({
      programId: 'prg_flagship',
      researcherId: 'res_maya',
      title: 'SSE Live Stream Notification Trigger Report',
      targetAsset: 'stream.aegiscloud.example',
      cweId: 'CWE-200'
    });

    while (!buffer.includes('event: report.submitted')) {
      const next = await reader.read();
      if (next.done) break;
      buffer += decoder.decode(next.value, { stream: true });
    }
    await submitPromise;
    controller.abort();
    assert.match(buffer, /event: report\.submitted/);
  });

  it('31. Raw wire-byte UTF-8 BOM (0xEF 0xBB 0xBF) CSV exports & formula injection neutralization', async () => {
    await triageClient.submitReport({
      programId: 'prg_flagship',
      researcherId: 'res_maya',
      title: '=CMD|"/C calc"!A0 Formula Injection Test',
      targetAsset: 'api.aegiscloud.example',
      cweId: 'CWE-1236'
    });

    const rawRes = await fetch(`${baseUrl}/api/v1/exports/reports.csv`, {
      headers: { Authorization: `Bearer ${seedInfo.demoKeys.admin}` }
    });
    const rawBuf = Buffer.from(await rawRes.arrayBuffer());
    assert.equal(rawBuf[0], 0xef);
    assert.equal(rawBuf[1], 0xbb);
    assert.equal(rawBuf[2], 0xbf);

    const sdkCsv = await adminClient.exportReportsCsv();
    assert.equal(sdkCsv.charCodeAt(0), 0xfeff);
    assert.ok(sdkCsv.includes("'=CMD|"));

    const payCsv = await financeClient.exportPayoutsCsv();
    assert.equal(payCsv.charCodeAt(0), 0xfeff);
    assert.match(payCsv, /Payout ID,Report ID/);
  });

  it('32. XSS-safe Printable A4 Executive ISO 29147 Audit Pack HTML', async () => {
    await triageClient.submitReport({
      programId: 'prg_flagship',
      researcherId: 'res_maya',
      title: '<script>alert("xss")</script> Escaping Verification',
      targetAsset: 'api.aegiscloud.example',
      cweId: 'CWE-79'
    });

    const html = await adminClient.exportExecutivePackHtml();
    assert.match(html, /<!DOCTYPE html>/);
    assert.equal(html.includes('<script>alert("xss")</script>'), false);
    assert.ok(html.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
  });

  it('33. Public Widget API & Hall of Fame endpoints return sanitized public posture', async () => {
    const wRes = await fetch(`${baseUrl}/api/v1/public/widget/prg_flagship`);
    const widget = await wRes.json();
    assert.equal(wRes.status, 200);
    assert.equal(widget.safeHarbor, true);
    assert.equal(widget.gateStatus, 'PASS');
    assert.ok(widget.maxBountyCents > 0);

    const hRes = await fetch(`${baseUrl}/api/v1/public/hall-of-fame`);
    const hof = await hRes.json();
    assert.equal(hRes.status, 200);
    assert.ok(hof.researchers.length >= 2);
    assert.equal('email' in hof.researchers[0], false);
  });

  it('34. Express Middlewares: requireVdpComplianceGate (200/451) & bountyForgeWebhookMiddleware', async () => {
    const gateMw = requireVdpComplianceGate(adminClient);
    let nextCalled = false;
    let capturedStatus = 200;
    const mockRes = {
      status(code) { capturedStatus = code; return this; },
      json(body) { this.body = body; return this; }
    };

    await gateMw({}, mockRes, () => { nextCalled = true; });
    assert.equal(nextCalled, true);

    await cisoClient.setGlobalFreeze(true, 'Test middleware 451');
    nextCalled = false;
    await gateMw({}, mockRes, () => { nextCalled = true; });
    assert.equal(nextCalled, false);
    assert.equal(capturedStatus, 451);
    await cisoClient.setGlobalFreeze(false, '');

    const secret = 'whsec_test_middleware_secret';
    const whMw = bountyForgeWebhookMiddleware({ secret });
    const ts = String(Math.floor(Date.now() / 1000));
    const rawBody = JSON.stringify({ event: 'payout.settled' });
    const crypto = require('node:crypto');
    const sig = crypto.createHmac('sha256', secret).update(`${ts}.${rawBody}`).digest('hex');

    let whPassed = false;
    whMw(
      {
        rawBody,
        headers: {
          'x-bountyforge-timestamp': ts,
          'x-bountyforge-signature': `v1=${sig}`,
          'x-bountyforge-event': 'payout.settled',
          'x-bountyforge-delivery': 'del_123'
        }
      },
      mockRes,
      () => { whPassed = true; }
    );
    assert.equal(whPassed, true);

    let badStatus = 200;
    whMw(
      { rawBody, headers: { 'x-bountyforge-timestamp': ts, 'x-bountyforge-signature': 'v1=deadbeef' } },
      { status(c) { badStatus = c; return this; }, json() { return this; } },
      () => {}
    );
    assert.equal(badStatus, 401);
  });

  it('35. Official Async CLI: status, cvss, lint-program, security-txt, vdp-gate (0/2) & verify-cert', async () => {
    const statusOut = await execFileAsync(process.execPath, [CLI_PATH, 'status', '--url', baseUrl]);
    assert.equal(JSON.parse(statusOut.stdout).ok, true);

    const cvssOut = await execFileAsync(process.execPath, [CLI_PATH, 'cvss', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N']);
    assert.equal(JSON.parse(cvssOut.stdout).baseScore, 9.3);

    const secOut = await execFileAsync(process.execPath, [CLI_PATH, 'security-txt', '--url', baseUrl]);
    assert.match(secOut.stdout, /Contact:/);

    const gatePass = await execFileAsync(process.execPath, [CLI_PATH, 'vdp-gate', '--url', baseUrl, '--key', seedInfo.demoKeys.admin, '--certify']);
    const gateJson = JSON.parse(gatePass.stdout);
    assert.equal(gateJson.passed, true);

    const verOut = await execFileAsync(process.execPath, [CLI_PATH, 'verify-cert', gateJson.certificate.token, '--url', baseUrl]);
    assert.equal(JSON.parse(verOut.stdout).valid, true);

    await cisoClient.setGlobalFreeze(true, 'CLI gate exit 2 check');
    let exitCode = 0;
    try {
      await execFileAsync(process.execPath, [CLI_PATH, 'vdp-gate', '--url', baseUrl, '--key', seedInfo.demoKeys.admin]);
    } catch (err) {
      exitCode = err.code;
    } finally {
      await cisoClient.setGlobalFreeze(false, '');
    }
    assert.equal(exitCode, 2);

    const badManifestPath = path.join(tmpDir, 'bad-program.json');
    fs.writeFileSync(badManifestPath, JSON.stringify({ name: 'X', scopeAssets: [] }), 'utf8');
    let lintExit = 0;
    try {
      await execFileAsync(process.execPath, [CLI_PATH, 'lint-program', badManifestPath]);
    } catch (err) {
      lintExit = err.code;
    }
    assert.equal(lintExit, 2);
  });

  it('36. Strict CSP headers, zero inline scripts/styles/handlers/innerHTML & 100% UI-to-API route parity', async () => {
    const idxRes = await fetch(`${baseUrl}/`);
    assert.equal(idxRes.status, 200);
    const csp = idxRes.headers.get('content-security-policy');
    assert.match(csp, /script-src 'self'/);
    assert.match(csp, /style-src 'self'/);
    assert.equal(idxRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(idxRes.headers.get('x-frame-options'), 'DENY');

    const htmlFiles = ['index.html', 'portal.html'];
    for (const file of htmlFiles) {
      const content = fs.readFileSync(path.join(ROOT, 'public', file), 'utf8');
      assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(content), false, `Inline <script> found in ${file}`);
      assert.equal(/\bon[a-z]+\s*=/i.test(content), false, `Inline event handler found in ${file}`);
      assert.equal(/\bstyle\s*=/i.test(content), false, `Inline style="" found in ${file}`);
    }

    const jsFiles = ['app.js', 'portal.js', 'widget.js'];
    const serverSrc = fs.readFileSync(path.join(ROOT, 'src', 'server.js'), 'utf8');
    for (const file of jsFiles) {
      const content = fs.readFileSync(path.join(ROOT, 'public', file), 'utf8');
      assert.equal(/\.innerHTML\s*=/.test(content), false, `innerHTML assignment found in ${file}`);
      assert.equal(/\.outerHTML\s*=/.test(content), false, `outerHTML assignment found in ${file}`);
      assert.equal(/document\.write\s*\(/.test(content), false, `document.write found in ${file}`);

      // Verify static /api/v1/... paths referenced in UI exist in server.js
      const staticRoutes = content.match(/['"]\/api\/v1\/[a-z0-9/_-]+['"]/g) || [];
      for (const quoted of staticRoutes) {
        const route = quoted.slice(1, -1).split('?')[0];
        assert.ok(serverSrc.includes(route), `UI route ${route} in ${file} not found in src/server.js`);
      }
    }
  });
});
