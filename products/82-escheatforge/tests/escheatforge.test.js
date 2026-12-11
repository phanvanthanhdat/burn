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

const ROOT = path.join(__dirname, '..');
const { createServer } = require('../src/server');
const { validateOutboundUrl, verifyAuditChain } = require('../src/security');
const {
  EscheatForgeClient,
  verifyDueDiligenceCertificate,
  verifyRemittanceCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  requireEscheatComplianceGate,
  escheatForgeWebhookMiddleware,
} = require('../sdk/index');

function startHttpServer(server) {
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ port: addr.port, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

function closeHttpServer(server) {
  return new Promise((resolve) => {
    server.closeAllConnections?.();
    server.close(() => resolve());
  });
}

test('EscheatForge Commercial Verification Suite (56 Subtests)', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'escheatforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');

  let server = createServer({ dataFile, allowLocalhostWebhooks: true });
  let { baseUrl } = await startHttpServer(server);

  const admin = new EscheatForgeClient({ baseUrl, apiKey: 'ef_admin_key' });
  const director = new EscheatForgeClient({ baseUrl, apiKey: 'ef_director_key' });
  const controller = new EscheatForgeClient({ baseUrl, apiKey: 'ef_controller_key' });
  const analyst = new EscheatForgeClient({ baseUrl, apiKey: 'ef_analyst_key' });
  const caMgr = new EscheatForgeClient({ baseUrl, apiKey: 'ef_ca_mgr_key' });
  const auditor = new EscheatForgeClient({ baseUrl, apiKey: 'ef_auditor_key' });

  let nyNoticeId = null;
  let nyDdCert = null;
  let caFilingId = null;
  let caFilingCert = null;
  let storedVaultDocId = null;
  let portalToken = null;
  let portalJti = null;
  let deWaiverId = null;

  t.after(async () => {
    await closeHttpServer(server);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('01. Health, Ed25519 JWKS, Zero-Leakage Widget Posture & Prometheus /metrics', async () => {
    const health = await admin.getHealth();
    assert.equal(health.ok, true);
    assert.equal(health.product, 'EscheatForge');
    assert.equal(health.holderDomicileState, 'DE');

    const jwks = await admin.getJwks();
    assert.equal(jwks.keys.length, 1);
    assert.equal(jwks.keys[0].crv, 'Ed25519');

    const pubRes = await fetch(`${baseUrl}/api/public/posture?cycle=2026-FALL`);
    assert.equal(pubRes.status, 200);
    const pub = await pubRes.json();
    assert.equal(pub.product, 'EscheatForge');
    assert.equal(pub.ownerName, undefined);
    assert.equal(pub.penaltyExposureCents, undefined);

    const metRes = await fetch(`${baseUrl}/metrics`);
    assert.equal(metRes.status, 200);
    const metText = await metRes.text();
    assert.match(metText, /escheatforge_open_liability_cents \d+/);
    assert.match(metText, /escheatforge_penalty_exposure_cents \d+/);
  });

  await t.test('02. 6-Role RBAC & CA-Only State Filing Manager Isolation (403)', async () => {
    // Auditor cannot register property items
    await assert.rejects(
      () => auditor.registerItem({ externalRef: 'AUD-1', propertyType: 'CK15', amountCents: 1000, ownerName: 'Test' }),
      (e) => e.status === 403 && e.code === 'FORBIDDEN_ROLE'
    );

    // CA-only manager sees ONLY CA items in /api/items
    const caList = await caMgr.listItems();
    assert.ok(caList.items.length >= 2);
    assert.ok(caList.items.every((i) => i.reportingState === 'CA'));

    // CA-only manager blocked from querying DE items or preparing DE filings
    await assert.rejects(
      () => caMgr.listItems('DE'),
      (e) => e.status === 403 && e.code === 'FORBIDDEN_STATE_SCOPE'
    );
    await assert.rejects(
      () => caMgr.prepareFiling({ stateCode: 'DE', cycleKey: '2026-FALL', negativeReport: true }),
      (e) => e.status === 403 && e.code === 'FORBIDDEN_STATE_SCOPE'
    );
  });

  await t.test('03. Prototype Pollution Defense (400 PROTOTYPE_POLLUTION_BLOCKED)', async () => {
    const res = await fetch(`${baseUrl}/api/items`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': 'ef_admin_key' },
      body: '{"externalRef":"POLL-1","__proto__":{"polluted":true}}',
    });
    assert.equal(res.status, 400);
    const body = await res.json();
    assert.equal(body.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('04. Texas v. New Jersey 1st Priority (Owner Last-Known US Address)', async () => {
    const res = await analyst.resolveJurisdiction({ ownerState: 'CA', ownerCountry: 'US', propertyType: 'CK15' });
    assert.equal(res.reportingState, 'CA');
    assert.equal(res.priorityRule, 'TEXAS_V_NJ_FIRST_PRIORITY_ADDRESS');
    assert.equal(res.dormancyYears, 3);
  });

  await t.test('05. Texas v. New Jersey 2nd Priority Fallback (Unknown/Foreign -> Holder DE Domicile)', async () => {
    const unk = await analyst.resolveJurisdiction({ ownerState: '', ownerCountry: 'UNKNOWN', propertyType: 'MS09' });
    assert.equal(unk.reportingState, 'DE');
    assert.equal(unk.priorityRule, 'TEXAS_V_NJ_SECOND_PRIORITY_DOMICILE');
    assert.equal(unk.dormancyYears, 5);

    const foreign = await analyst.resolveJurisdiction({ ownerState: '', ownerCountry: 'GB', propertyType: 'CK15' });
    assert.equal(foreign.reportingState, 'DE');
    assert.equal(foreign.priorityRule, 'TEXAS_V_NJ_SECOND_PRIORITY_DOMICILE');
  });

  await t.test('06. Statutory Exemptions: California Gift Card & Ohio B2B Exemption', async () => {
    const caGift = await analyst.resolveJurisdiction({ ownerState: 'CA', propertyType: 'SD01', hasExpirationOrFees: false });
    assert.equal(caGift.exempt, true);
    assert.equal(caGift.exemptionCode, 'EXEMPT_GIFT_CARD');

    // Delaware does NOT exempt gift cards!
    const deGift = await analyst.resolveJurisdiction({ ownerState: 'DE', propertyType: 'SD01', hasExpirationOrFees: false });
    assert.equal(deGift.exempt, false);

    // Ohio B2B exemption applies to ongoing business relationship
    const ohB2b = await analyst.resolveJurisdiction({
      ownerState: 'OH',
      propertyType: 'MS08',
      isB2bEntity: true,
      hasActiveBusinessRelationship: true,
    });
    assert.equal(ohB2b.exempt, true);
    assert.equal(ohB2b.exemptionCode, 'EXEMPT_B2B');

    // Delaware has NO B2B exemption
    const deB2b = await analyst.resolveJurisdiction({
      ownerState: 'DE',
      propertyType: 'MS08',
      isB2bEntity: true,
      hasActiveBusinessRelationship: true,
    });
    assert.equal(deB2b.exempt, false);
  });

  await t.test('07. Static Rule Linter: Blocks Illegal Premature Dormancy & Suppressed Negative Report (409)', async () => {
    const bad = await director.lintRule({
      stateCode: 'DE',
      dormancyYears: { CK15: 2 }, // Statutory DE CK15 is 5 years!
      ddMinDaysBeforeFiling: 15, // Statutory DE minimum is 60 days!
      negativeReportRequired: false, // Statutory DE requires negative report!
    });
    assert.equal(bad.passed, false);
    assert.ok(bad.errors.some((e) => e.code === 'PREMATURE_DORMANCY_VIOLATION'));
    assert.ok(bad.errors.some((e) => e.code === 'STATUTORY_DD_WINDOW_VIOLATION'));
    assert.ok(bad.errors.some((e) => e.code === 'NEGATIVE_REPORT_MANDATE_VIOLATION'));

    await assert.rejects(
      () => director.createRule({
        stateCode: 'DE',
        dormancyYears: { CK15: 2 },
        publishImmediately: true,
      }),
      (e) => e.status === 409 && e.code === 'RULE_LINT_BLOCKED'
    );
  });

  await t.test('08. Custom Statutory Rule Draft & Clean Publish', async () => {
    const draft = await director.createRule({
      stateCode: 'WA',
      dormancyYears: { CK01: 1, CK15: 3 },
      ddThresholdCents: 5000, // stricter than WA $75 floor -> valid!
      ddMinDaysBeforeFiling: 60,
      negativeReportRequired: true,
    });
    assert.equal(draft.status, 'DRAFT');
    const pub = await director.publishRule(draft.id);
    assert.equal(pub.status, 'PUBLISHED');
  });

  await t.test('09. Property Item Registration & Duplicate externalRef Rejection (409)', async () => {
    const created = await analyst.registerItem({
      externalRef: 'CHK-CA-2026-NEW',
      propertyType: 'CK15',
      amountCents: 42500,
      ownerName: 'Bay Area BioLabs Inc',
      ownerAddress: '100 Pine St',
      ownerCity: 'San Francisco',
      ownerState: 'CA',
      ownerZip: '94111',
      originationDate: '2023-06-01T00:00:00.000Z',
      lastActivityDate: '2023-06-01T00:00:00.000Z',
    });
    assert.equal(created.reportingState, 'CA');
    assert.equal(created.evaluation.computedStatus, 'DUE_DILIGENCE_REQUIRED');

    await assert.rejects(
      () => analyst.registerItem({
        externalRef: 'CHK-CA-2026-NEW',
        propertyType: 'CK15',
        amountCents: 42500,
        ownerName: 'Duplicate',
      }),
      (e) => e.status === 409 && e.code === 'DUPLICATE_PROPERTY_ITEM'
    );
  });

  await t.test('10. Seeded Overdue DE Fallback Item Computes Exact BigInt Interest & 25% Penalty Exposure', async () => {
    const list = await admin.listItems('DE');
    const overdue = list.items.find((i) => i.id === 'prop_de_overdue_fallback');
    assert.ok(overdue);
    assert.equal(overdue.reportingState, 'DE');
    assert.equal(overdue.priorityRule, 'TEXAS_V_NJ_SECOND_PRIORITY_DOMICILE');
    assert.equal(overdue.evaluation.computedStatus, 'OVERDUE_UNREMITTED');
    // 25% of 62000 cents = 15500 cents exactly
    assert.equal(overdue.evaluation.penaltyExposureCents, 15500);
    assert.ok(overdue.evaluation.interestExposureCents > 0);
  });

  await t.test('11. New York >= $1,000 Certified Mail Statutory Enforcement (422 CERTIFIED_MAIL_REQUIRED)', async () => {
    // Attempting FIRST_CLASS_MAIL for $1,850 NY credit balance must fail with 422
    await assert.rejects(
      () => analyst.dispatchDueDiligence('prop_ny_highval', { mailClass: 'FIRST_CLASS_MAIL' }),
      (e) => e.status === 422 && e.code === 'CERTIFIED_MAIL_REQUIRED'
    );

    // Sending CERTIFIED_MAIL_RRR succeeds
    const res = await analyst.dispatchDueDiligence('prop_ny_highval', {
      mailClass: 'CERTIFIED_MAIL_RRR',
      trackingNumber: 'USPS-CERT-NY-99012',
    });
    assert.equal(res.notice.mailClass, 'CERTIFIED_MAIL_RRR');
    nyNoticeId = res.notice.id;
  });

  await t.test('12. Return Post Office (RPO) Tracking on Due-Diligence Notice', async () => {
    const rpo = await analyst.markDueDiligenceRpo(nyNoticeId, 'USPS Return to Sender — No Forwarding Address');
    assert.equal(rpo.rpoReturned, true);
    assert.match(rpo.rpoReason, /No Forwarding Address/);
  });

  await t.test('13. Due-Diligence Dual-Control SoD Enforcement (409 SELF_APPROVAL_FORBIDDEN)', async () => {
    // Dispatcher (analyst) or same user cannot certify own notice
    // Dispatch a notice as director, then try to certify as director
    const dRes = await director.dispatchDueDiligence('prop_ca_payroll', {
      mailClass: 'FIRST_CLASS_MAIL',
      trackingNumber: 'USPS-CA-2026-4412',
    });
    await assert.rejects(
      () => director.certifyDueDiligence(dRes.notice.id),
      (e) => e.status === 409 && e.code === 'SELF_APPROVAL_FORBIDDEN'
    );
    // Treasury controller certifies cleanly -> EFDD1
    const cert = await controller.certifyDueDiligence(dRes.notice.id);
    assert.ok(cert.certificate.token.startsWith('EFDD1.'));
  });

  await t.test('14. Due-Diligence EFDD1 Certification & Offline Ed25519 Verification', async () => {
    const certified = await director.certifyDueDiligence(nyNoticeId, { notes: 'NY Certified RRR receipt audited' });
    assert.ok(certified.certificate.token.startsWith('EFDD1.'));
    nyDdCert = certified.certificate.token;

    const jwks = await admin.getJwks();
    const check = verifyDueDiligenceCertificate(nyDdCert, jwks);
    assert.equal(check.valid, true);
    assert.equal(check.payload.itemId, 'prop_ny_highval');
    assert.equal(check.payload.mailClass, 'CERTIFIED_MAIL_RRR');
  });

  await t.test('15. Premature Escheatment Hard Block on Active Non-Dormant Item (409 PREMATURE_ESCHEAT_BLOCKED)', async () => {
    await assert.rejects(
      () => controller.prepareFiling({ stateCode: 'TX', cycleKey: '2026-SUMMER', itemIds: ['prop_tx_active'] }),
      (e) => e.status === 409 && e.code === 'PREMATURE_ESCHEAT_BLOCKED'
    );
  });

  await t.test('16. Exempt Property Hard Block on CA Gift Card & OH B2B Credit (409 EXEMPT_PROPERTY_BLOCKED)', async () => {
    await assert.rejects(
      () => controller.prepareFiling({ stateCode: 'CA', cycleKey: '2026-FALL', itemIds: ['prop_ca_giftcard'] }),
      (e) => e.status === 409 && e.code === 'EXEMPT_PROPERTY_BLOCKED'
    );
    await assert.rejects(
      () => controller.prepareFiling({ stateCode: 'OH', cycleKey: '2026-FALL', itemIds: ['prop_oh_b2b'] }),
      (e) => e.status === 409 && e.code === 'EXEMPT_PROPERTY_BLOCKED'
    );
  });

  await t.test('17. Missing Statutory Due-Diligence Hard Block (409 DUE_DILIGENCE_REQUIRED)', async () => {
    const items = await admin.listItems('CA');
    const newCa = items.items.find((i) => i.externalRef === 'CHK-CA-2026-NEW');
    await assert.rejects(
      () => controller.prepareFiling({ stateCode: 'CA', cycleKey: '2026-FALL', itemIds: [newCa.id] }),
      (e) => e.status === 409 && e.code === 'DUE_DILIGENCE_REQUIRED'
    );
  });

  await t.test('18. Owner Activity Contact Resets Dormancy Clock & Blocks Escheatment', async () => {
    const items = await admin.listItems('CA');
    const newCa = items.items.find((i) => i.externalRef === 'CHK-CA-2026-NEW');
    const react = await analyst.reactivateItem(newCa.id, {
      channel: 'PHONE_VERIFICATION',
      note: 'Owner confirmed active address — clock reset 3 years',
    });
    assert.equal(react.status, 'OWNER_REACTIVATED');
    assert.equal(react.evaluation.computedStatus, 'OWNER_REACTIVATED');
    assert.equal(react.evaluation.isDormant, false);

    // Now attempting to escheat reactivated item is blocked as premature!
    await assert.rejects(
      () => controller.prepareFiling({ stateCode: 'CA', cycleKey: '2026-FALL', itemIds: [newCa.id] }),
      (e) => e.status === 409 && e.code === 'PREMATURE_ESCHEAT_BLOCKED'
    );
  });

  await t.test('19. Direct Owner Claim & Reissue Settles Obligation Without State Escheatment', async () => {
    const extra = await analyst.registerItem({
      externalRef: 'CHK-FL-2026-CLAIM',
      propertyType: 'CK01',
      amountCents: 22000,
      ownerName: 'Carlos Rivera',
      ownerState: 'FL',
      originationDate: '2024-06-01T00:00:00.000Z',
      lastActivityDate: '2024-06-01T00:00:00.000Z',
    });
    const claimed = await controller.claimItem(extra.id, {
      payoutMethod: 'ACH_REISSUE',
      payoutReference: 'ACH-998123',
    });
    assert.equal(claimed.status, 'OWNER_CLAIMED');
    assert.equal(claimed.evaluation.computedStatus, 'OWNER_CLAIMED');
  });

  await t.test('20. Prepare CA 2026-FALL Filing: Individual + De Minimis Aggregate Roll-Up & Balanced GAAP JEs', async () => {
    // prop_ca_payroll ($145 -> individual, DD sent) + prop_ca_aggregate ($18.50 < $25 -> AGGREGATE roll-up)
    const filing = await controller.prepareFiling({
      stateCode: 'CA',
      cycleKey: '2026-FALL',
      itemIds: ['prop_ca_payroll', 'prop_ca_aggregate'],
    });
    caFilingId = filing.id;
    assert.equal(filing.individualReportedCents, 14500);
    assert.equal(filing.aggregateReportedCents, 1850);
    assert.equal(filing.aggregateCount, 1);
    assert.equal(filing.totalRemittanceCents, 16350);
    assert.equal(filing.jeBalanced, true);
    assert.equal(filing.totalDebitsCents, filing.totalCreditsCents);
    assert.equal(filing.totalDebitsCents, 32700); // Reclass + Remit JEs
    assert.ok(filing.naupaSummary.sha256.length === 64);
  });

  await t.test('21. Authentic Fixed-Width NAUPA II Record Export (HOLDER / PROP / AGGR / SUMMARY)', async () => {
    const res = await fetch(`${baseUrl}/api/exports/naupa2.txt?filingId=${encodeURIComponent(caFilingId)}`, {
      headers: { 'X-API-Key': 'ef_admin_key' },
    });
    assert.equal(res.status, 200);
    const shaHeader = res.headers.get('x-naupa-sha256');
    assert.ok(shaHeader && shaHeader.length === 64);
    const text = await res.text();
    const lines = text.trim().split(/\r?\n/);
    assert.equal(lines.length, 4); // 1 HOLDER + 1 PROP + 1 AGGR + 1 SUMMARY
    assert.ok(lines[0].startsWith('1841928374')); // Record 1 + Holder FEIN
    assert.ok(lines[1].startsWith('6CK01000000014500')); // Record 6 + CK01 + 14500 cents
    assert.ok(lines[2].startsWith('6AGGR000000001850')); // Record 6 + AGGR + 1850 cents
    assert.ok(lines[3].startsWith('9000001000001')); // Record 9 + 1 indiv + 1 aggr
  });

  await t.test('22. State Filing Dual-Control SoD Enforcement (409 SELF_APPROVAL_FORBIDDEN)', async () => {
    await assert.rejects(
      () => controller.certifyFiling(caFilingId),
      (e) => e.status === 409 && e.code === 'SELF_APPROVAL_FORBIDDEN'
    );
  });

  await t.test('23. State Filing EFRT1 Certification, Lock & Offline Ed25519 Verification', async () => {
    const locked = await director.certifyFiling(caFilingId, {
      stateConfirmationNumber: 'CA-SCO-2026-99104',
      notes: 'CA 2026-FALL NAUPA II remitted',
    });
    assert.equal(locked.locked, true);
    assert.equal(locked.status, 'CERTIFIED_REMITTED');
    assert.ok(locked.certificate.token.startsWith('EFRT1.'));
    caFilingCert = locked.certificate.token;

    const jwks = await admin.getJwks();
    const check = verifyRemittanceCertificate(caFilingCert, jwks);
    assert.equal(check.valid, true);
    assert.equal(check.payload.stateCode, 'CA');
    assert.equal(check.payload.totalRemittanceCents, 16350);
  });

  await t.test('24. Remitted Items Transition to REMITTED & Block Post-Remittance Reactivation (409)', async () => {
    const items = await admin.listItems('CA');
    const payroll = items.items.find((i) => i.id === 'prop_ca_payroll');
    assert.equal(payroll.status, 'REMITTED');
    await assert.rejects(
      () => analyst.reactivateItem('prop_ca_payroll'),
      (e) => e.status === 409 && e.code === 'ALREADY_REMITTED'
    );
  });

  await t.test('25. Locked Historical Filing Immutability Guard (423 FILING_LOCKED)', async () => {
    await assert.rejects(
      () => controller.prepareFiling({ stateCode: 'DE', cycleKey: '2025-SPRING', negativeReport: true }),
      (e) => e.status === 423 && e.code === 'FILING_LOCKED'
    );
    await assert.rejects(
      () => director.certifyFiling('fil_demo_de_2025'),
      (e) => e.status === 423 && e.code === 'FILING_LOCKED'
    );
  });

  await t.test('26. Statutory Negative ("Zero") Report Filing Compilation & Certification', async () => {
    const neg = await controller.prepareFiling({
      stateCode: 'FL',
      cycleKey: '2026-SPRING',
      negativeReport: true,
    });
    assert.equal(neg.negativeReport, true);
    assert.equal(neg.totalRemittanceCents, 0);
    const cert = await director.certifyFiling(neg.id, { stateConfirmationNumber: 'FL-NEG-2026-001' });
    assert.equal(cert.status, 'CERTIFIED_REMITTED');
    assert.equal(cert.negativeReport, true);
  });

  await t.test('27. ERP Close Gate Blocked on Overdue Unremitted DE Item -> VDA Waiver (EFWA1) Unblocks to PASS', async () => {
    const blocked = await admin.getGate('2026-FALL');
    assert.equal(blocked.status, 'BLOCKED');
    assert.ok(blocked.blockers.some((b) => b.code === 'OVERDUE_UNREMITTED_PROPERTY'));

    // Request Dual-Control VDA Waiver for DE overdue item
    const w = await director.requestWaiver({
      waiverType: 'VDA_AUDIT_PROGRAM',
      stateCode: 'DE',
      itemId: 'prop_de_overdue_fallback',
      reason: 'Enrolled in Delaware Secretary of State VDA Program — remittance scheduled per VDA agreement',
    });
    deWaiverId = w.id;

    // SoD: requester cannot self-approve
    await assert.rejects(
      () => director.approveWaiver(deWaiverId),
      (e) => e.status === 409 && e.code === 'SELF_APPROVAL_FORBIDDEN'
    );

    const app = await controller.approveWaiver(deWaiverId);
    assert.equal(app.status, 'APPROVED');
    assert.ok(app.certificate.token.startsWith('EFWA1.'));
    const v = verifyWaiverCertificate(app.certificate.token, await admin.getJwks());
    assert.equal(v.valid, true);

    const passed = await admin.getGate('2026-FALL');
    assert.equal(passed.status, 'PASS');
    assert.equal(passed.passed, true);
  });

  await t.test('28. Waiver Revocation Re-Blocks Gate -> Re-Approval Restores PASS', async () => {
    const rev = await director.revokeWaiver(deWaiverId, 'Test revocation');
    assert.equal(rev.status, 'REVOKED');
    const reBlocked = await admin.getGate('2026-FALL');
    assert.equal(reBlocked.status, 'BLOCKED');

    // Issue fresh VDA waiver so subsequent tests operate on clean PASS state
    const w2 = await director.requestWaiver({
      waiverType: 'VDA_AUDIT_PROGRAM',
      stateCode: 'DE',
      itemId: 'prop_de_overdue_fallback',
      reason: 'Delaware VDA active protection',
    });
    await controller.approveWaiver(w2.id);
    const passAgain = await admin.getGate('2026-FALL');
    assert.equal(passAgain.status, 'PASS');
  });

  await t.test('29. Global State Audit Freeze Blocks Mutations (423 GLOBAL_FREEZE_ACTIVE)', async () => {
    await director.setGlobalFreeze(true, 'Multi-state contingent-fee audit freeze');
    await assert.rejects(
      () => analyst.registerItem({ externalRef: 'FRZ-1', propertyType: 'CK15', amountCents: 5000, ownerName: 'Frozen' }),
      (e) => e.status === 423 && e.code === 'GLOBAL_FREEZE_ACTIVE'
    );
    await director.setGlobalFreeze(false, 'Freeze lifted');
  });

  await t.test('30. 24-Hour Cooldown Posture Radar (EFPS1 / 429) & Offline SDK Verification', async () => {
    const first = await director.runRadar({ cycleKey: '2026-FALL' });
    assert.ok(first.certificate.token.startsWith('EFPS1.'));
    const check = verifyPostureCertificate(first.certificate.token, await admin.getJwks());
    assert.equal(check.valid, true);

    await assert.rejects(
      () => director.runRadar({ cycleKey: '2026-FALL' }),
      (e) => e.status === 429 && e.code === 'RADAR_COOLDOWN_ACTIVE'
    );

    const forced = await director.runRadar({ cycleKey: '2026-FALL', force: true });
    assert.equal(forced.cycleKey, '2026-FALL');
  });

  await t.test('31. 10-Year RUUPA AES-256-GCM AAD Vault: Encrypt & Decrypt Round-Trip', async () => {
    const secret = 'USPS-CERTIFIED-RRR-940711189956 | OWNER: HUDSON QUANT ADVISORS | NY $1,850.00';
    const meta = await director.storeVaultDocument({
      entityId: 'ent_meridian_us',
      stateCode: 'NY',
      itemId: 'prop_ny_highval',
      docType: 'DUE_DILIGENCE_CERTIFIED_MAIL',
      title: 'NY Certified Mail Green Card Receipt',
      content: secret,
      legalHold: true,
    });
    storedVaultDocId = meta.id;
    assert.equal(meta.content, undefined);
    const dec = await director.decryptVaultDocument(storedVaultDocId);
    assert.equal(dec.content, secret);
  });

  await t.test('32. Vault Zero-Downtime KEK Rotation Re-Wraps DEKs Cleanly', async () => {
    const rot = await director.rotateVaultKek();
    assert.notEqual(rot.activeKekId, rot.previousKekId);
    assert.ok(rot.rewrappedDeks >= 1);
    const dec = await director.decryptVaultDocument(storedVaultDocId);
    assert.match(dec.content, /HUDSON QUANT ADVISORS/);
  });

  await t.test('33. Vault Ciphertext/AAD Tamper Detection (422 VAULT_TAMPER_DETECTED)', async () => {
    const meta = await director.storeVaultDocument({
      entityId: 'ent_meridian_us',
      title: 'Tamper Target',
      content: 'Unaltered certified receipt',
      legalHold: false,
    });
    const raw = server.store.getState().vault.documents.find((d) => d.id === meta.id);
    raw.ciphertextHex = (raw.ciphertextHex[0] === 'a' ? 'b' : 'a') + raw.ciphertextHex.slice(1);
    await assert.rejects(
      () => director.decryptVaultDocument(meta.id),
      (e) => e.status === 422 && e.code === 'VAULT_TAMPER_DETECTED'
    );
  });

  await t.test('34. Vault 10-Year Legal Hold Guard (409) -> Release -> Crypto-Shredding (410)', async () => {
    await assert.rejects(
      () => director.shredVaultDocument(storedVaultDocId),
      (e) => e.status === 409 && e.code === 'LEGAL_HOLD_ACTIVE'
    );
    await director.setVaultLegalHold(storedVaultDocId, false, '10-year RUUPA statute expired');
    const shredded = await director.shredVaultDocument(storedVaultDocId);
    assert.equal(shredded.shredded, true);
    await assert.rejects(
      () => director.decryptVaultDocument(storedVaultDocId),
      (e) => e.status === 410 && e.code === 'VAULT_DOCUMENT_SHREDDED'
    );
  });

  await t.test('35. Zero-Leakage Owner Reactivation Portal Auth (Salted Scrypt PIN -> EFCP1)', async () => {
    const bad = await fetch(`${baseUrl}/api/portal/auth`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ inviteId: 'inv_demo_owner_ca', pin: '000000' }),
    });
    assert.equal(bad.status, 401);

    // Create a fresh invite for an unremitted owner (own_lonestar_tx) to test portal self-service reactivation
    const inv = await admin.request('POST', '/api/portal/invites', {
      ownerId: 'own_lonestar_tx',
      ownerName: 'LoneStar Cloud LLC',
      stateCode: 'TX',
      pin: '551902',
    });
    const ok = await fetch(`${baseUrl}/api/portal/auth`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ inviteId: inv.id, pin: '551902' }),
    });
    assert.equal(ok.status, 200);
    const auth = await ok.json();
    assert.ok(auth.token.startsWith('EFCP1.'));
    assert.equal(auth.ownerId, 'own_lonestar_tx');
    portalToken = auth.token;
    portalJti = auth.jti;
  });

  await t.test('36. Owner Portal Strict Isolation (403) & Zero-Leakage Field Stripping', async () => {
    const sumRes = await fetch(`${baseUrl}/api/portal/summary`, {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    assert.equal(sumRes.status, 200);
    const sum = await sumRes.json();
    assert.equal(sum.owner.id, 'own_lonestar_tx');
    assert.equal(sum.items.length, 1);
    assert.equal(sum.items[0].id, 'prop_tx_active');
    assert.equal(sum.items[0].penaltyExposureCents, undefined, 'Penalty exposure must NEVER leak to owner portal');
    assert.equal(sum.items[0].interestExposureCents, undefined, 'Interest exposure must NEVER leak to owner portal');

    // Cross-owner reactivation attempt returns 403 PORTAL_OWNER_ISOLATION
    const cross = await fetch(`${baseUrl}/api/portal/reactivate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${portalToken}` },
      body: JSON.stringify({ itemId: 'prop_ny_highval' }),
    });
    assert.equal(cross.status, 403);
    assert.equal((await cross.json()).code, 'PORTAL_OWNER_ISOLATION');
  });

  await t.test('37. Owner Portal Self-Service Reactivation & Instant JTI Token Revocation (401)', async () => {
    const reactRes = await fetch(`${baseUrl}/api/portal/reactivate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${portalToken}` },
      body: JSON.stringify({ itemId: 'prop_tx_active', note: 'Owner verified via portal' }),
    });
    assert.equal(reactRes.status, 200);
    const react = await reactRes.json();
    assert.equal(react.status, 'OWNER_REACTIVATED');

    await admin.request('POST', '/api/portal/revoke', { jti: portalJti, reason: 'Owner logged out' });
    const afterRevoke = await fetch(`${baseUrl}/api/portal/summary`, {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    assert.equal(afterRevoke.status, 401);
    assert.equal((await afterRevoke.json()).code, 'PORTAL_TOKEN_REVOKED');
  });

  await t.test('38. Zero-Downtime Dual-Key Ed25519 JWKS Rotation Verifies Old & New Certs', async () => {
    const rot = await admin.rotateSigningKeys();
    assert.equal(rot.keys.length, 2);

    const freshPosture = await director.runRadar({ cycleKey: '2026-FALL', force: true });
    const jwks = await admin.getJwks();
    assert.equal(jwks.keys.length, 2);

    const oldCheck = verifyRemittanceCertificate(caFilingCert, jwks);
    const newCheck = verifyPostureCertificate(freshPosture.certificate.token, jwks);
    assert.equal(oldCheck.valid, true);
    assert.equal(newCheck.valid, true);
    assert.notEqual(oldCheck.kid, newCheck.kid);
  });

  await t.test('39. Hardened Protocol-First & Obfuscated-IP SSRF Defense', async () => {
    const cases = [
      ['file:///etc/passwd', 'SSRF_PROTOCOL_BLOCKED'],
      ['ftp://example.com/hook', 'SSRF_PROTOCOL_BLOCKED'],
      ['https://user:pass@example.com/hook', 'SSRF_CREDENTIALS_BLOCKED'],
      ['http://2130706433/hook', 'SSRF_OBFUSCATED_IP_BLOCKED'],
      ['http://0x7f000001/hook', 'SSRF_OBFUSCATED_IP_BLOCKED'],
      ['http://0177.0.0.1/hook', 'SSRF_OBFUSCATED_IP_BLOCKED'],
      ['http://169.254.169.254/latest/meta-data/', 'SSRF_PRIVATE_IP_BLOCKED'],
      ['http://[::ffff:169.254.169.254]/latest/meta-data/', 'SSRF_PRIVATE_IP_BLOCKED'],
      ['http://[::ffff:127.0.0.1]/hook', 'SSRF_PRIVATE_IP_BLOCKED'],
      ['http://metadata.google.internal/computeMetadata/v1/', 'SSRF_METADATA_BLOCKED'],
    ];
    for (const [url, expected] of cases) {
      const check = validateOutboundUrl(url, { allowLocalhost: false });
      assert.equal(check.allowed, false, `Expected SSRF block for ${url}`);
      assert.equal(check.code, expected, `Unexpected code for ${url}: ${check.code}`);
    }
    assert.equal(validateOutboundUrl('https://treasury.example.com/webhooks', { allowLocalhost: false }).allowed, true);
  });

  await t.test('40. Live Local Dual-Secret HMAC Webhook Delivery, Rotation, Replay & Express Verifier', async () => {
    const received = [];
    const hookReceiver = http.createServer((req, res) => {
      let body = '';
      req.on('data', (d) => { body += d; });
      req.on('end', () => {
        received.push({ headers: req.headers, rawBody: body });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"ok":true}');
      });
    });
    const hookInfo = await startHttpServer(hookReceiver);
    try {
      const ep = await admin.createWebhook({ name: 'Treasury ERP Hook', url: `${hookInfo.baseUrl}/hook`, events: ['*'] });
      const origSecret = ep.secret;
      const rotated = await admin.rotateWebhookSecret(ep.id);
      assert.notEqual(rotated.secret, origSecret);
      assert.equal(rotated.previousSecret, origSecret);

      await director.runRadar({ cycleKey: '2026-FALL', force: true });
      assert.ok(received.length >= 1);
      const last = received[received.length - 1];
      for (const sec of [rotated.secret, origSecret]) {
        const mw = escheatForgeWebhookMiddleware({ secret: sec });
        let nextCalled = false;
        mw({ headers: last.headers, rawBody: last.rawBody }, { setHeader() {}, end() {} }, () => { nextCalled = true; });
        assert.equal(nextCalled, true);
      }

      const { deliveries } = await admin.listWebhooks();
      const replayed = await admin.replayWebhookDelivery(deliveries[0].id);
      assert.equal(replayed.status, 'DELIVERED');
      assert.equal(replayed.replayedFrom, deliveries[0].id);
    } finally {
      await closeHttpServer(hookReceiver);
    }
  });

  await t.test('41. Live Server-Sent Events (/api/events) Real-Time Broadcast', async () => {
    const ac = new AbortController();
    const res = await fetch(`${baseUrl}/api/events`, {
      headers: { 'X-API-Key': 'ef_admin_key' },
      signal: ac.signal,
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buf = '';

    buf += decoder.decode((await reader.read()).value, { stream: true });
    assert.match(buf, /event: connected/);

    const p = director.runRadar({ cycleKey: '2026-FALL', force: true });
    buf += decoder.decode((await reader.read()).value, { stream: true });
    await p;
    assert.match(buf, /event: radar\.completed/);
    ac.abort();
  });

  await t.test('42. Raw Wire-Byte UTF-8 BOM (0xEF 0xBB 0xBF) CSVs & Excel Formula Neutralization', async () => {
    // Register future-year active item with Excel formula payload so it never impacts 2026-FALL gate
    await analyst.registerItem({
      externalRef: 'CSV-FORMULA-TEST',
      propertyType: 'CK15',
      amountCents: 12000,
      ownerName: '=HYPERLINK("http://evil.example","Click")',
      ownerState: 'WA',
      originationDate: '2026-08-01T00:00:00.000Z',
      lastActivityDate: '2026-08-01T00:00:00.000Z',
      description: '+SUM(A1:A5)',
    });

    for (const ep of ['/api/exports/items.csv', '/api/exports/filings-je.csv', '/api/exports/due-diligence.csv']) {
      const res = await fetch(`${baseUrl}${ep}`, { headers: { 'X-API-Key': 'ef_admin_key' } });
      assert.equal(res.status, 200);
      const bytes = new Uint8Array(await res.arrayBuffer());
      assert.equal(bytes[0], 0xef, `${ep} missing BOM byte 0`);
      assert.equal(bytes[1], 0xbb, `${ep} missing BOM byte 1`);
      assert.equal(bytes[2], 0xbf, `${ep} missing BOM byte 2`);
      const text = Buffer.from(bytes.slice(3)).toString('utf8');
      if (ep.includes('items.csv')) {
        assert.ok(text.includes("'=HYPERLINK("));
        assert.ok(text.includes("'+SUM(A1:A5)"));
      }
    }
  });

  await t.test('43. XSS-Safe Printable A4 RUUPA & NAUPA II Audit Dossier HTML', async () => {
    await analyst.registerItem({
      externalRef: 'XSS-HTML-TEST',
      propertyType: 'CK15',
      amountCents: 9000,
      ownerName: 'XSS Test Owner',
      ownerState: 'WA',
      originationDate: '2026-08-05T00:00:00.000Z',
      lastActivityDate: '2026-08-05T00:00:00.000Z',
      description: '<script>alert("xss")</script>',
    });
    const res = await fetch(`${baseUrl}/api/exports/audit-pack.html?cycle=2026-FALL`, {
      headers: { 'X-API-Key': 'ef_admin_key' },
    });
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.ok(!html.includes('<script>alert("xss")</script>'));
    assert.ok(html.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
  });

  await t.test('44. Express requireEscheatComplianceGate Middleware (HTTP 451 Blocked / 200 Pass)', async () => {
    const mw = requireEscheatComplianceGate({ baseUrl, apiKey: 'ef_admin_key', cycleKey: '2026-FALL' });
    let nextOk = false;
    await mw({}, { setHeader() {}, end() {} }, () => { nextOk = true; });
    assert.equal(nextOk, true);

    await director.setGlobalFreeze(true, 'Middleware 451 check');
    let status = 0;
    let body = '';
    await mw(
      {},
      {
        set statusCode(v) { status = v; },
        get statusCode() { return status; },
        setHeader() {},
        end(b) { body = b; },
      },
      () => { assert.fail('next() must not fire when gate blocked'); }
    );
    assert.equal(status, 451);
    assert.equal(JSON.parse(body).code, 'ESCHEAT_GATE_BLOCKED');
    await director.setGlobalFreeze(false, 'Restore PASS');
  });

  await t.test('45. Official Async CLI (status, resolve-jurisdiction, lint-rule, escheat-gate 0/2, verify-cert)', async () => {
    const cliPath = path.join(ROOT, 'bin', 'escheatforge.js');

    const statusOut = await execFileAsync(process.execPath, [cliPath, 'status', `--url=${baseUrl}`, '--api-key=ef_admin_key']);
    assert.equal(JSON.parse(statusOut.stdout).gateStatus, 'PASS');

    const resOut = await execFileAsync(process.execPath, [cliPath, 'resolve-jurisdiction', '--owner-state=', '--type=MS09', `--url=${baseUrl}`, '--api-key=ef_admin_key']);
    assert.equal(JSON.parse(resOut.stdout).reportingState, 'DE');

    const gatePass = await execFileAsync(process.execPath, [cliPath, 'escheat-gate', '--cycle=2026-FALL', `--url=${baseUrl}`, '--api-key=ef_admin_key']);
    assert.equal(JSON.parse(gatePass.stdout).passed, true);

    const certOk = await execFileAsync(process.execPath, [cliPath, 'verify-cert', caFilingCert, '--prefix=EFRT1', `--url=${baseUrl}`, '--api-key=ef_admin_key']);
    assert.equal(JSON.parse(certOk.stdout).valid, true);

    const badRuleFile = path.join(tmpDir, 'bad-rule.json');
    fs.writeFileSync(badRuleFile, JSON.stringify({ stateCode: 'DE', dormancyYears: { CK15: 1 }, negativeReportRequired: false }));
    await assert.rejects(
      () => execFileAsync(process.execPath, [cliPath, 'lint-rule', badRuleFile]),
      (err) => err.code === 2
    );

    await director.setGlobalFreeze(true, 'CLI exit 2 check');
    await assert.rejects(
      () => execFileAsync(process.execPath, [cliPath, 'escheat-gate', '--cycle=2026-FALL', `--url=${baseUrl}`, '--api-key=ef_admin_key']),
      (err) => err.code === 2
    );
    await director.setGlobalFreeze(false, 'Restore PASS');
  });

  await t.test('46. Integer-Cent Strict Validation Rejects Fractional Floating-Point Cents (400)', async () => {
    await assert.rejects(
      () => analyst.registerItem({
        externalRef: 'FLOAT-REJECT-1',
        propertyType: 'CK15',
        amountCents: 123.45,
        ownerName: 'Float Test',
      }),
      (e) => e.status === 400 && e.code === 'INVALID_INTEGER_CENTS'
    );
  });

  await t.test('47. Invalid NAUPA Property Code Rejection (400 INVALID_NAUPA_CODE)', async () => {
    await assert.rejects(
      () => analyst.registerItem({
        externalRef: 'BAD-NAUPA-1',
        propertyType: 'ZZ99',
        amountCents: 5000,
        ownerName: 'Bad Code',
      }),
      (e) => e.status === 400 && e.code === 'INVALID_NAUPA_CODE'
    );
  });

  await t.test('48. Non-Existent Filing NAUPA Export Returns 404 FILING_NOT_FOUND', async () => {
    const res = await fetch(`${baseUrl}/api/exports/naupa2.txt?filingId=fil_missing`, {
      headers: { 'X-API-Key': 'ef_admin_key' },
    });
    assert.equal(res.status, 404);
    assert.equal((await res.json()).code, 'FILING_NOT_FOUND');
  });

  await t.test('49. Certificate Verification Rejects Tampered Payload & Wrong Prefix', async () => {
    const jwks = await admin.getJwks();
    const wrongPrefix = verifyDueDiligenceCertificate(caFilingCert, jwks);
    assert.equal(wrongPrefix.valid, false);
    assert.equal(wrongPrefix.reason, 'PREFIX_MISMATCH');

    const parts = caFilingCert.split('.');
    const tampered = `${parts[0]}.${parts[1]}.${parts[2]}A.${parts[3]}`;
    const badSig = verifyRemittanceCertificate(tampered, jwks);
    assert.equal(badSig.valid, false);
  });

  await t.test('50. Unauthenticated Private API Calls Return 401 UNAUTHORIZED', async () => {
    const res = await fetch(`${baseUrl}/api/items`);
    assert.equal(res.status, 401);
    assert.equal((await res.json()).code, 'UNAUTHORIZED');
  });

  await t.test('51. Statutory Rules Directory Covers DE/CA/NY/TX/IL/OH/FL/WA with Authentic Statutes', async () => {
    const { statutoryRules } = await admin.listRules();
    const codes = new Set(statutoryRules.map((r) => r.stateCode));
    for (const st of ['DE', 'CA', 'NY', 'TX', 'IL', 'OH', 'FL', 'WA']) {
      assert.ok(codes.has(st), `Missing statutory rule for ${st}`);
    }
    const ny = statutoryRules.find((r) => r.stateCode === 'NY');
    assert.equal(ny.ddCertifiedThresholdCents, 100000);
    const tx = statutoryRules.find((r) => r.stateCode === 'TX');
    assert.equal(tx.ddThresholdCents, 25000);
  });

  await t.test('52. Illinois Low $5 Aggregate Limit vs Delaware $50 Aggregate Limit Precision', async () => {
    const ilItem = await analyst.registerItem({
      externalRef: 'IL-AGG-TEST',
      propertyType: 'CK15',
      amountCents: 1200, // $12 -> above IL $5 aggregate cap (must report individually!)
      ownerName: 'Chicago Parts Co',
      ownerState: 'IL',
      originationDate: '2026-06-01T00:00:00.000Z',
      lastActivityDate: '2026-06-01T00:00:00.000Z',
    });
    assert.equal(ilItem.evaluation.aggregateEligible, false);

    const deSmall = await analyst.registerItem({
      externalRef: 'DE-AGG-TEST',
      propertyType: 'CK15',
      amountCents: 1200, // $12 -> below DE $50 aggregate cap (aggregate eligible!)
      ownerName: 'Wilmington Small LLC',
      ownerState: 'DE',
      originationDate: '2026-06-01T00:00:00.000Z',
      lastActivityDate: '2026-06-01T00:00:00.000Z',
    });
    assert.equal(deSmall.evaluation.aggregateEligible, true);
  });

  await t.test('53. Tamper-Evident SHA-256 Audit Log Chain Verification & Tamper Detection', async () => {
    const audit = await admin.getAudit();
    assert.equal(audit.chain.valid, true);
    assert.ok(audit.chain.count >= 25);

    const clone = JSON.parse(JSON.stringify(server.store.getState().auditLog));
    clone[4].actor = 'tampered-user';
    const tampered = verifyAuditChain(clone);
    assert.equal(tampered.valid, false);
    assert.equal(tampered.reason, 'HASH_TAMPER_DETECTED');
  });

  await t.test('54. Strict CSP Header & Frontend Hygiene Audit (Zero Inline JS/CSS/innerHTML)', async () => {
    const indexRes = await fetch(`${baseUrl}/`);
    assert.equal(indexRes.status, 200);
    const csp = indexRes.headers.get('content-security-policy');
    assert.ok(csp && csp.includes("script-src 'self'") && csp.includes("style-src 'self'"));

    for (const file of ['index.html', 'portal.html']) {
      const content = fs.readFileSync(path.join(ROOT, 'public', file), 'utf8');
      assert.ok(!/<script(?![^>]*\bsrc=)/i.test(content), `${file} must not contain inline <script>`);
      assert.ok(!/\son[a-z]+\s*=/i.test(content), `${file} must not contain inline event handlers`);
      assert.ok(!/\sstyle\s*=/i.test(content), `${file} must not contain inline style attributes`);
    }
    for (const file of ['app.js', 'portal.js', 'widget.js']) {
      const content = fs.readFileSync(path.join(ROOT, 'public', file), 'utf8');
      assert.ok(!/\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML|document\.write/i.test(content), `${file} must not use unsafe HTML sinks`);
    }
  });

  await t.test('55. 100% UI-to-API Route Parity Verification', async () => {
    const serverSrc = fs.readFileSync(path.join(ROOT, 'src', 'server.js'), 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js'];
    const apiPaths = new Set();
    for (const f of uiFiles) {
      const src = fs.readFileSync(path.join(ROOT, 'public', f), 'utf8');
      const matches = src.matchAll(/['"`](\/api\/[a-z0-9\-/]+)/gi);
      for (const m of matches) apiPaths.add(m[1]);
    }
    assert.ok(apiPaths.size >= 15, `Expected >=15 UI API paths, got ${apiPaths.size}`);
    for (const route of apiPaths) {
      const clean = route.replace(/\/$/, '');
      assert.ok(
        serverSrc.includes(clean) || serverSrc.includes(clean.replace(/\//g, '\\/')),
        `UI calls ${route} which was not matched in src/server.js`
      );
    }
  });

  await t.test('56. AtomicStore Cold-Restart Disk Persistence Verification', async () => {
    await closeHttpServer(server);
    server = createServer({ dataFile, allowLocalhostWebhooks: true });
    const restarted = await startHttpServer(server);
    baseUrl = restarted.baseUrl;

    const freshAdmin = new EscheatForgeClient({ baseUrl, apiKey: 'ef_admin_key' });
    const filings = await freshAdmin.listFilings();
    const caF = filings.filings.find((f) => f.id === caFilingId);
    assert.ok(caF);
    assert.equal(caF.locked, true);
    assert.equal(caF.certificate.token, caFilingCert);

    const audit = await freshAdmin.getAudit();
    assert.equal(audit.chain.valid, true);

    const dd = await freshAdmin.listDueDiligence();
    const nyNotice = dd.notices.find((n) => n.id === nyNoticeId);
    assert.ok(nyNotice);
    assert.equal(nyNotice.certificate.token, nyDdCert);
  });
});
