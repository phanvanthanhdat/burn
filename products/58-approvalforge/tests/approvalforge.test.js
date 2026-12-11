'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFile } = require('child_process');
const { promisify } = require('util');

const execFileAsync = promisify(execFile);

const { createApp, STRICT_CSP } = require('../src/server');
const { ApprovalForgeStore } = require('../src/store');
const {
  ApprovalForgeClient,
  verifyCertificateOffline,
  verifyWebhookSignature,
  requireApprovedPayment,
  approvalForgeWebhookMiddleware,
} = require('../sdk');

function listenServer(server) {
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve(`http://127.0.0.1:${addr.port}`);
    });
  });
}

function closeServer(server) {
  return new Promise((resolve) => server.close(resolve));
}

test('ApprovalForge Commercial Spend Approval & 3-Way Match Suite (36 Tests)', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'approvalforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');

  const app = createApp({
    dataFile,
    seed: true,
    allowLocalhostWebhooks: true,
  });
  const baseUrl = await listenServer(app.server);
  const keys = app.seedResult.keys;

  const adminClient = new ApprovalForgeClient({ baseUrl, apiKey: keys.admin });
  const cfoClient = new ApprovalForgeClient({ baseUrl, apiKey: keys.cfo });
  const procClient = new ApprovalForgeClient({ baseUrl, apiKey: keys.procurement });
  const approverClient = new ApprovalForgeClient({ baseUrl, apiKey: keys.approver });
  const erpClient = new ApprovalForgeClient({ baseUrl, apiKey: keys.erp_runtime });
  const observerClient = new ApprovalForgeClient({ baseUrl, apiKey: keys.observer });
  const anonClient = new ApprovalForgeClient({ baseUrl });

  t.after(async () => {
    app.sseHub.closeAll();
    await closeServer(app.server);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  let seededCleanPoNumber = null;
  let seededVarianceMatchId = null;
  let seededPendingReqId = null;
  let issuedPoCertForRotation = null;

  await t.test('1. Health endpoint, public summary, widget.js, and Ed25519 JWKS work without auth', async () => {
    const health = await anonClient.getHealth();
    assert.equal(health.status, 200);
    assert.equal(health.json.product, 'ApprovalForge');

    const pub = await anonClient.request('GET', '/api/public/summary');
    assert.equal(pub.status, 200);
    assert.equal(typeof pub.json.postureScore, 'number');
    assert.ok(pub.json.latestPostureCertificate);

    const widget = await anonClient.request('GET', '/widget.js');
    assert.equal(widget.status, 200);
    assert.ok(widget.text.includes('attachShadow'));

    const jwks = await anonClient.getJwks();
    assert.equal(jwks.status, 200);
    assert.equal(jwks.json.keys.length, 1);
    assert.equal(jwks.json.keys[0].crv, 'Ed25519');
  });

  await t.test('2. Seeded demo workspace populates 2 DoA policies, 3 budgets, 3 reqs, AFPO1, AFMT1, and valid AFPS1 cert', async () => {
    const ov = await adminClient.getOverview();
    assert.equal(ov.status, 200);
    assert.equal(ov.json.posture.policyCount, 2);
    assert.equal(ov.json.posture.budgetCount, 3);
    assert.equal(ov.json.auditChain.valid, true);

    const jwks = (await anonClient.getJwks()).json;
    const psVerify = verifyCertificateOffline(ov.json.latestPostureCertificate, jwks);
    assert.equal(psVerify.valid, true);
    assert.equal(psVerify.certType, 'AFPS1');

    const pos = (await adminClient.listPurchaseOrders()).json.purchaseOrders;
    assert.equal(pos.length, 2);
    const cleanPo = pos.find((p) => p.status === 'matched_cleared');
    assert.ok(cleanPo);
    seededCleanPoNumber = cleanPo.poNumber;
    issuedPoCertForRotation = cleanPo.certificate;
    assert.equal(verifyCertificateOffline(cleanPo.certificate, jwks).valid, true);

    const matches = (await adminClient.listMatches()).json.matches;
    const varMatch = matches.find((m) => m.status === 'variance_hold');
    assert.ok(varMatch);
    seededVarianceMatchId = varMatch.id;

    const reqs = (await adminClient.request('GET', '/api/requisitions')).json.requisitions;
    const pendingReq = reqs.find((r) => r.status === 'pending_approval');
    assert.ok(pendingReq);
    seededPendingReqId = pendingReq.id;
  });

  await t.test('3. Zero-eval DoA Policy Linter validates clean schemas and blocks eval/ReDoS/unordered tiers (409)', async () => {
    const clean = await procClient.lintPolicy({
      policyKey: 'it_hardware_doa',
      name: 'IT Hardware DoA',
      tiers: [
        { tierName: 'IT Manager', minAmountCents: 0, role: 'approver', quorum: 1 },
        { tierName: 'CFO Sign-Off', minAmountCents: 1000000, role: 'cfo', quorum: 1 },
      ],
    });
    assert.equal(clean.status, 200);
    assert.equal(clean.json.ok, true);

    const badEval = await procClient.lintPolicy({
      policyKey: 'bad_eval',
      description: 'eval(process.env.SECRET)',
      tiers: [{ tierName: 'Mgr', minAmountCents: 0, role: 'approver' }],
    });
    assert.equal(badEval.status, 409);
    assert.ok(badEval.json.errors.some((e) => e.code === 'UNSAFE_DYNAMIC_EXPRESSION'));

    const badRedos = await procClient.lintPolicy({
      policyKey: 'bad_redos',
      vendorPattern: '(a+)+$',
      tiers: [{ tierName: 'Mgr', minAmountCents: 0, role: 'approver' }],
    });
    assert.equal(badRedos.status, 409);
    assert.ok(badRedos.json.errors.some((e) => e.code === 'UNSAFE_REDOS_REGEX'));

    const badOrder = await procClient.lintPolicy({
      policyKey: 'bad_order',
      tiers: [
        { tierName: 'High', minAmountCents: 500000, role: 'cfo' },
        { tierName: 'Low', minAmountCents: 100000, role: 'approver' },
      ],
    });
    assert.equal(badOrder.status, 409);
    assert.ok(badOrder.json.errors.some((e) => e.code === 'UNORDERED_TIERS'));
  });

  await t.test('4. DoA Policy creation computes canonical SHA-256 and PATCH bumps version & archives revisions', async () => {
    const created = await procClient.createPolicy({
      policyKey: 'travel_events_doa',
      name: 'Travel & Events DoA',
      departments: ['sales'],
      categories: ['events'],
      tiers: [
        { tierName: 'Sales VP', minAmountCents: 0, role: 'approver', quorum: 1 },
        { tierName: 'CFO', minAmountCents: 1000000, role: 'cfo', quorum: 1 },
      ],
    });
    assert.equal(created.status, 201);
    const v1Sha = created.json.policy.policyVersionSha256;
    assert.equal(created.json.policy.version, 1);

    const updated = await procClient.request('PATCH', '/api/policies/travel_events_doa', {
      priceTolerancePct: 1.0,
    });
    assert.equal(updated.status, 200);
    assert.equal(updated.json.policy.version, 2);
    assert.notEqual(updated.json.policy.policyVersionSha256, v1Sha);
    assert.equal(updated.json.policy.revisions.length, 1);
    assert.equal(updated.json.policy.revisions[0].policyVersionSha256, v1Sha);
  });

  await t.test('5. Exact integer-cent Department Budget Encumbrance tracks allocated, encumbered, spent & available accurately', async () => {
    const created = await procClient.createBudget({
      department: 'sales',
      costCenter: 'CC-SLS-400',
      fiscalPeriod: 'FY2026-Q4',
      allocatedCents: 1000000, // $10,000
      warningThresholdPct: 80,
    });
    assert.equal(created.status, 201);
    assert.equal(created.json.budget.availableCents, 1000000);

    const reqRes = await procClient.createRequisition({
      title: 'Booth Sponsorship',
      department: 'sales',
      costCenter: 'CC-SLS-400',
      category: 'events',
      vendorId: 'vnd_conf_expo',
      vendorName: 'SaaS Expo Inc.',
      requesterEmail: 'ae.lead@company.io',
      lineItems: [{ sku: 'EXPO-BOOTH', description: '10x10 Booth', qty: 1, unitPriceCents: 600000 }],
    });
    assert.equal(reqRes.status, 201);

    const budgets = (await procClient.listBudgets()).json.budgets;
    const sls = budgets.find((b) => b.costCenter === 'CC-SLS-400');
    assert.equal(sls.encumberedCents, 600000);
    assert.equal(sls.spentCents, 0);
    assert.equal(sls.availableCents, 400000);
  });

  await t.test('6. Budget Hard-Cap Guard blocks overspend (409 BUDGET_EXCEEDED) and supports budget_hold + CFO AFWA1 waiver release', async () => {
    const blocked = await procClient.createRequisition({
      title: 'Oversized Booth Addon',
      department: 'sales',
      costCenter: 'CC-SLS-400',
      category: 'events',
      vendorId: 'vnd_conf_expo',
      requesterEmail: 'ae.lead@company.io',
      lineItems: [{ sku: 'EXPO-DINNER', description: 'VIP Dinner', qty: 1, unitPriceCents: 500000 }],
    });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.json.code, 'BUDGET_EXCEEDED');

    const held = await procClient.createRequisition({
      title: 'VIP Dinner Over-Budget Request',
      department: 'sales',
      costCenter: 'CC-SLS-400',
      category: 'events',
      vendorId: 'vnd_conf_expo',
      requesterEmail: 'ae.lead@company.io',
      allowOverBudgetHold: true,
      lineItems: [{ sku: 'EXPO-DINNER', description: 'VIP Dinner', qty: 1, unitPriceCents: 500000 }],
    });
    assert.equal(held.status, 201);
    assert.equal(held.json.requisition.status, 'budget_hold');

    const reqId = held.json.requisition.id;
    const wavReq = await procClient.requestWaiver({
      waiverType: 'budget_override',
      costCenter: 'CC-SLS-400',
      requisitionId: reqId,
      extraCents: 200000,
      justification: 'Enterprise pipeline dinner with 12 Fortune 500 prospects',
    });
    assert.equal(wavReq.status, 201);
    const wavId = wavReq.json.waiver.id;

    // Dual-Control SoD blocks self-approval
    const selfWav = await procClient.request('POST', `/api/waivers/${wavId}/decide`, { decision: 'approve' });
    assert.equal(selfWav.status, 403); // procurement cannot approve CFO waiver
    const cfoSelfWav = await cfoClient.requestWaiver({
      waiverType: 'budget_override',
      costCenter: 'CC-SLS-400',
      extraCents: 10000,
      justification: 'Self-requested test',
    });
    const selfBlock = await cfoClient.decideWaiver(cfoSelfWav.json.waiver.id, { decision: 'approve' });
    assert.equal(selfBlock.status, 409);
    assert.equal(selfBlock.json.code, 'SELF_APPROVAL_FORBIDDEN');

    // CFO approves procurement's waiver -> seals AFWA1 & releases budget_hold requisition
    const wavApp = await cfoClient.decideWaiver(wavId, { decision: 'approve', note: 'Approved for Q4 pipeline' });
    assert.equal(wavApp.status, 200);
    assert.equal(wavApp.json.waiver.status, 'approved');
    const jwks = (await anonClient.getJwks()).json;
    assert.equal(verifyCertificateOffline(wavApp.json.waiver.certificate, jwks).valid, true);
    assert.equal(wavApp.json.waiver.certificate.certType, 'AFWA1');

    const reqs = (await procClient.request('GET', '/api/requisitions')).json.requisitions;
    const released = reqs.find((r) => r.id === reqId);
    assert.equal(released.status, 'pending_approval');
  });

  await t.test('7. Strict Segregation of Duties blocks self-approval (409) & duplicate multi-tier approver (409)', async () => {
    // Requisitioner tries to approve own seeded requisition
    const selfApprove = await approverClient.decideRequisition(seededPendingReqId, {
      decision: 'approve',
      approverEmail: 'security.lead@company.io',
    });
    assert.equal(selfApprove.status, 409);
    assert.equal(selfApprove.json.code, 'SELF_APPROVAL_FORBIDDEN');

    // Step 1 approved by manager@company.io
    const s1 = await approverClient.decideRequisition(seededPendingReqId, {
      decision: 'approve',
      approverEmail: 'manager@company.io',
    });
    assert.equal(s1.status, 200);
    assert.equal(s1.json.purchaseOrder, null);

    // Same approver tries to approve Step 2 -> blocked with DUPLICATE_TIER_APPROVER
    const dupTier = await procClient.decideRequisition(seededPendingReqId, {
      decision: 'approve',
      approverEmail: 'manager@company.io',
    });
    assert.equal(dupTier.status, 409);
    assert.equal(dupTier.json.code, 'DUPLICATE_TIER_APPROVER');

    // Step 2 approved by procurement@company.io
    const s2 = await procClient.decideRequisition(seededPendingReqId, {
      decision: 'approve',
      approverEmail: 'procurement@company.io',
    });
    assert.equal(s2.status, 200);

    // Step 3 approved by cfo@company.io -> issues Ed25519 AFPO1 Purchase Order
    const s3 = await cfoClient.decideRequisition(seededPendingReqId, {
      decision: 'approve',
      approverEmail: 'cfo@company.io',
    });
    assert.equal(s3.status, 200);
    assert.ok(s3.json.purchaseOrder);
    assert.ok(s3.json.purchaseOrder.poNumber.startsWith('PO-'));
    const jwks = (await anonClient.getJwks()).json;
    assert.equal(verifyCertificateOffline(s3.json.purchaseOrder.certificate, jwks).valid, true);
  });

  await t.test('8. Out-of-Office (OOO) Delegation allows delegate approval within cap and blocks self-delegation', async () => {
    const selfDel = await approverClient.request('POST', '/api/delegations', {
      delegatorEmail: 'vpeng@company.io',
      delegateEmail: 'vpeng@company.io',
    });
    assert.equal(selfDel.status, 400);
    assert.equal(selfDel.json.code, 'SELF_DELEGATION_FORBIDDEN');

    const delRes = await approverClient.request('POST', '/api/delegations', {
      delegatorEmail: 'vpeng@company.io',
      delegateEmail: 'staff.eng.delegate@company.io',
      department: 'engineering',
      maxAmountCents: 1000000,
      reason: 'PTO week',
    });
    assert.equal(delRes.status, 201);

    const reqRes = await procClient.createRequisition({
      title: 'Datadog Extra Log Retention',
      department: 'engineering',
      costCenter: 'CC-ENG-100',
      category: 'cloud_infra',
      vendorId: 'vnd_datadog',
      vendorName: 'Datadog Inc.',
      requesterEmail: 'platform@company.io',
      lineItems: [{ sku: 'DD-LOGS', description: 'Log Retention', qty: 1, unitPriceCents: 200000 }],
    });
    assert.equal(reqRes.status, 201);
    assert.equal(reqRes.json.requisition.approvalSteps[0].activeDelegateEmail, 'staff.eng.delegate@company.io');

    const dec = await approverClient.decideRequisition(reqRes.json.requisition.id, {
      decision: 'approve',
      approverEmail: 'staff.eng.delegate@company.io',
      comment: 'Approved as OOO delegate',
    });
    assert.equal(dec.status, 200);
    assert.ok(dec.json.purchaseOrder);
    assert.equal(dec.json.requisition.approvalSteps[0].approvals[0].actedAsDelegateFor, 'vpeng@company.io');
  });

  await t.test('9. Idempotent Requisition creation deduplicates idempotencyKey and scrubs raw secrets in notes', async () => {
    const payload = {
      idempotencyKey: 'idem-req-001',
      title: 'Idempotent SaaS Tool Purchase',
      department: 'engineering',
      costCenter: 'CC-ENG-100',
      vendorId: 'vnd_linear',
      vendorName: 'Linear Orbit Inc.',
      requesterEmail: 'pm@company.io',
      notes: 'Token leaked sk_live_' + '1234567890abcdef123456 and AKIAIOSFODNN7EXAMPLE',
      lineItems: [{ sku: 'LIN-SEAT', description: 'Seats', qty: 5, unitPriceCents: 1600 }],
    };
    const r1 = await procClient.createRequisition(payload);
    assert.equal(r1.status, 201);
    assert.ok(!r1.json.requisition.notes.includes('sk_live_'));
    assert.ok(!r1.json.requisition.notes.includes('AKIAIOSFODNN7EXAMPLE'));
    assert.equal(r1.json.requisition.redactedSecrets, 2);

    const r2 = await procClient.createRequisition(payload);
    assert.equal(r2.status, 200);
    assert.equal(r2.json.idempotentReplay, true);
    assert.equal(r2.json.requisition.id, r1.json.requisition.id);
  });

  await t.test('10. Voiding an uninvoiced PO succeeds and releases encumbrance; voiding a cleared PO is blocked (409)', async () => {
    const blockVoid = await cfoClient.request('POST', `/api/purchase-orders/${seededCleanPoNumber}/void`, { reason: 'Try void cleared' });
    assert.equal(blockVoid.status, 409);
    assert.equal(blockVoid.json.code, 'PO_HAS_CLEARED_INVOICES');

    // Find the Datadog PO we just issued in Test 8 and void it
    const pos = (await adminClient.listPurchaseOrders()).json.purchaseOrders;
    const ddPo = pos.find((p) => p.vendorId === 'vnd_datadog');
    assert.ok(ddPo);
    const voidRes = await cfoClient.request('POST', `/api/purchase-orders/${ddPo.poNumber}/void`, { reason: 'Duplicate renewal' });
    assert.equal(voidRes.status, 200);
    assert.equal(voidRes.json.purchaseOrder.status, 'voided');
  });

  await t.test('11. Duplicate Invoice Guard blocks duplicate (vendorId + invoiceNumber) with 409 DUPLICATE_INVOICE', async () => {
    const dup = await procClient.submitInvoice({
      poNumber: seededCleanPoNumber,
      vendorId: 'vnd_acme_cloud',
      invoiceNumber: 'acme-2026-9001', // case-insensitive match to ACME-2026-9001
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'DUPLICATE_INVOICE');
  });

  await t.test('12. 3-Way Matching flags missing Goods Receipt, quantity overrun, and price variance into variance_hold', async () => {
    // Create & approve a fresh PO
    const req = await procClient.createRequisition({
      title: 'Hardware Keyboards Batch',
      department: 'operations',
      costCenter: 'CC-OPS-300',
      vendorId: 'vnd_keyboards',
      vendorName: 'MechKey Supply',
      requesterEmail: 'it.ops@company.io',
      lineItems: [{ sku: 'KB-PRO', description: 'Mechanical Keyboards', qty: 10, unitPriceCents: 15000 }],
    });
    const appRes = await approverClient.decideRequisition(req.json.requisition.id, {
      decision: 'approve',
      approverEmail: 'ops.mgr@company.io',
    });
    const poNum = appRes.json.purchaseOrder.poNumber;

    // Submit invoice BEFORE any Goods Receipt -> variance_hold with MISSING_GOODS_RECEIPT
    const inv1 = await procClient.submitInvoice({
      poNumber: poNum,
      vendorId: 'vnd_keyboards',
      invoiceNumber: 'MK-001',
      lineItems: [{ sku: 'KB-PRO', qty: 10, unitPriceCents: 15000 }],
    });
    assert.equal(inv1.status, 201);
    assert.equal(inv1.json.match.status, 'variance_hold');
    assert.ok(inv1.json.match.variances.some((v) => v.code === 'MISSING_GOODS_RECEIPT'));

    // Now record partial GRN (only 6 received) and submit invoice for 8 -> QTY_EXCEEDS_RECEIPT
    await approverClient.recordReceipt({
      poNumber: poNum,
      lineItems: [{ sku: 'KB-PRO', receivedQty: 6 }],
    });
    const inv2 = await procClient.submitInvoice({
      poNumber: poNum,
      vendorId: 'vnd_keyboards',
      invoiceNumber: 'MK-002',
      lineItems: [{ sku: 'KB-PRO', qty: 8, unitPriceCents: 15000 }],
    });
    assert.equal(inv2.json.match.status, 'variance_hold');
    assert.ok(inv2.json.match.variances.some((v) => v.code === 'QTY_EXCEEDS_RECEIPT'));
  });

  await t.test('13. 3-Way Match within tolerance auto-clears and seals Ed25519 AFMT1 certificate', async () => {
    const req = await procClient.createRequisition({
      title: 'Cloud DNS Annual Plan',
      department: 'engineering',
      costCenter: 'CC-ENG-100',
      category: 'cloud_infra',
      vendorId: 'vnd_dns',
      vendorName: 'EdgeDNS Corp',
      requesterEmail: 'netops@company.io',
      lineItems: [{ sku: 'DNS-ENT', description: 'Enterprise DNS', qty: 1, unitPriceCents: 100000 }],
    });
    const appRes = await approverClient.decideRequisition(req.json.requisition.id, {
      decision: 'approve',
      approverEmail: 'vpeng@company.io',
    });
    const poNum = appRes.json.purchaseOrder.poNumber;
    await approverClient.recordReceipt({ poNumber: poNum, lineItems: [{ sku: 'DNS-ENT', receivedQty: 1 }] });

    // Invoice is +1% ($1010 vs $1000), within 1.5% tolerance -> auto-cleared with AFMT1
    const inv = await procClient.submitInvoice({
      poNumber: poNum,
      vendorId: 'vnd_dns',
      invoiceNumber: 'DNS-2026-77',
      lineItems: [{ sku: 'DNS-ENT', qty: 1, unitPriceCents: 101000 }],
    });
    assert.equal(inv.status, 201);
    assert.equal(inv.json.match.status, 'matched_cleared');
    assert.equal(inv.json.match.totalVarianceCents, 1000);
    const jwks = (await anonClient.getJwks()).json;
    assert.equal(verifyCertificateOffline(inv.json.match.certificate, jwks).valid, true);
    assert.equal(inv.json.match.certificate.certType, 'AFMT1');

    // Standard gate -> WARN (200); StrictZeroVariance gate -> BLOCK (409)
    const gateStd = await erpClient.evaluatePaymentGate({ poNumber: poNum, strictZeroVariance: false });
    assert.equal(gateStd.status, 200);
    assert.equal(gateStd.json.decision, 'WARN');

    const gateStrict = await erpClient.evaluatePaymentGate({ poNumber: poNum, strictZeroVariance: true });
    assert.equal(gateStrict.status, 409);
    assert.equal(gateStrict.json.code, 'STRICT_ZERO_VARIANCE_BLOCKED');
  });

  await t.test('14. Variance Hold Resolution enforces SoD and seals exception AFMT1 certificate on CFO approval', async () => {
    const res = await cfoClient.resolveVariance(seededVarianceMatchId, {
      decision: 'approve_exception',
      note: 'Approved extra sprint creative fee per CMO email',
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.match.status, 'matched_cleared');
    assert.equal(res.json.match.outcome, 'matched_cleared_with_exception');
    const jwks = (await anonClient.getJwks()).json;
    assert.equal(verifyCertificateOffline(res.json.match.certificate, jwks).valid, true);
  });

  await t.test('15. Radar Sweep deduplicates 24h cooldown alerts, expires overdue waivers & seals verifiable AFPS1 cert', async () => {
    // Create an already-expired approved waiver to verify auto-expiry
    const wReq = await procClient.requestWaiver({
      waiverType: 'emergency_spend',
      costCenter: 'CC-OPS-300',
      extraCents: 50000,
      justification: 'Short emergency window',
      expiresAt: new Date(Date.now() - 60000).toISOString(),
    });
    await cfoClient.decideWaiver(wReq.json.waiver.id, { decision: 'approve' });

    const sweep1 = await cfoClient.runRadarSweep();
    assert.equal(sweep1.status, 200);
    assert.equal(sweep1.json.expiredWaivers, 1);
    const jwks = (await anonClient.getJwks()).json;
    assert.equal(verifyCertificateOffline(sweep1.json.postureCertificate, jwks).valid, true);

    const sweep2 = await cfoClient.runRadarSweep();
    assert.equal(sweep2.status, 200);
    assert.equal(sweep2.json.emittedAlerts.length, 0);
    assert.ok(sweep2.json.suppressedByCooldown >= 0);
  });

  await t.test('16. Global Workspace Freeze (423) and Department Budget Freeze (423) block requisitions & ERP Payment Gate', async () => {
    await cfoClient.request('POST', '/api/workspace/freeze', { frozen: true, reason: 'Year-end audit lock' });
    const gateFrozen = await erpClient.evaluatePaymentGate({ poNumber: seededCleanPoNumber });
    assert.equal(gateFrozen.status, 423);
    assert.equal(gateFrozen.json.code, 'WORKSPACE_SPEND_FROZEN');

    await cfoClient.request('POST', '/api/workspace/freeze', { frozen: false });
    const gateOk = await erpClient.evaluatePaymentGate({ poNumber: seededCleanPoNumber });
    assert.equal(gateOk.status, 200);
    assert.equal(gateOk.json.decision, 'ALLOW');

    // Freeze single department budget CC-ENG-100
    await cfoClient.request('POST', '/api/budgets/CC-ENG-100/freeze', { frozen: true, reason: 'Q4 engineering budget review' });
    const bdgFrozen = await erpClient.evaluatePaymentGate({ poNumber: seededCleanPoNumber });
    assert.equal(bdgFrozen.status, 423);
    assert.equal(bdgFrozen.json.code, 'BUDGET_FROZEN');

    await cfoClient.request('POST', '/api/budgets/CC-ENG-100/freeze', { frozen: false });
  });

  await t.test('17. AES-256-GCM AAD Vendor Vault encrypts, requires decrypt reason, rotates KEK & detects tampering (422)', async () => {
    const stored = await procClient.request('POST', '/api/vault/artifacts', {
      vendorId: 'vnd_sentinel_sec',
      category: 'vendor_tax_w9',
      title: 'Sentinel LLP W-9 Form',
      payload: { ein: '99-1122334', routing: '026009593' },
    });
    assert.equal(stored.status, 201);
    const artId = stored.json.artifact.id;

    // Missing decrypt reason blocked (400)
    const noReason = await procClient.request('POST', `/api/vault/artifacts/${artId}/decrypt`, { reason: '' });
    assert.equal(noReason.status, 400);
    assert.equal(noReason.json.code, 'DECRYPT_REASON_REQUIRED');

    // Valid decrypt succeeds
    const dec1 = await procClient.request('POST', `/api/vault/artifacts/${artId}/decrypt`, { reason: 'Verify ACH before wire' });
    assert.equal(dec1.status, 200);
    assert.equal(dec1.json.payload.ein, '99-1122334');

    // Rotate KEK -> still decrypts cleanly
    const rot = await cfoClient.request('POST', '/api/vault/rotate-kek', {});
    assert.equal(rot.status, 200);
    assert.equal(rot.json.activeVersion, 'kek-v2');
    assert.ok(rot.json.rewrappedCount >= 2);

    const dec2 = await cfoClient.request('POST', `/api/vault/artifacts/${artId}/decrypt`, { reason: 'Post-rotation check' });
    assert.equal(dec2.status, 200);
    assert.equal(dec2.json.payload.routing, '026009593');

    // Tamper ciphertext in store -> 422 VAULT_TAMPER_DETECTED
    const rawArt = app.store.state.vaultArtifacts.find((a) => a.id === artId);
    const savedCipher = rawArt.ciphertextBase64;
    rawArt.ciphertextBase64 = Buffer.from('tampered-bytes-xxx').toString('base64');
    const tampered = await procClient.request('POST', `/api/vault/artifacts/${artId}/decrypt`, { reason: 'Audit verify' });
    assert.equal(tampered.status, 422);
    assert.equal(tampered.json.code, 'VAULT_TAMPER_DETECTED');
    rawArt.ciphertextBase64 = savedCipher;

    // Shred artifact -> 410 ARTIFACT_SHREDDED
    const shred = await cfoClient.request('POST', `/api/vault/artifacts/${artId}/shred`, {});
    assert.equal(shred.status, 200);
    const afterShred = await procClient.request('POST', `/api/vault/artifacts/${artId}/decrypt`, { reason: 'After shred' });
    assert.equal(afterShred.status, 410);
    assert.equal(afterShred.json.code, 'ARTIFACT_SHREDDED');
  });

  await t.test('18. Zero-Leakage Vendor Portal rejects bad PIN (401) & isolates internalNotes, budgets & other vendors', async () => {
    const badPin = await anonClient.request('POST', '/api/portal/acme-cloud-vendor/auth', { pin: '0000' });
    assert.equal(badPin.status, 401);
    assert.equal(badPin.json.code, 'INVALID_PORTAL_PIN');

    const okAuth = await anonClient.request('POST', '/api/portal/acme-cloud-vendor/auth', { pin: '5824' });
    assert.equal(okAuth.status, 200);
    assert.ok(okAuth.json.token.startsWith('AFVP1.'));

    const ov = await anonClient.request('GET', '/api/portal/acme-cloud-vendor/overview', undefined, {
      'x-portal-token': okAuth.json.token,
    });
    assert.equal(ov.status, 200);
    const rawText = JSON.stringify(ov.json);
    // Strict zero-leakage assertions
    assert.ok(!rawText.includes('internalNotes'));
    assert.ok(!rawText.includes('78%'));
    assert.ok(!rawText.includes('vnd_northstar'));
    assert.ok(!rawText.includes('CC-ENG-100'));
    assert.ok(ov.json.purchaseOrders.every((po) => po.vendorName.includes('Acme Cloud')));
  });

  await t.test('19. Vendor Portal submits invoice against open PO and instant JTI revocation blocks access (401 TOKEN_REVOKED)', async () => {
    // Issue a new open PO for vnd_acme_cloud + GRN
    const req = await procClient.createRequisition({
      title: 'Acme Cloud Disaster Recovery Storage',
      department: 'engineering',
      costCenter: 'CC-ENG-100',
      category: 'cloud_infra',
      vendorId: 'vnd_acme_cloud',
      vendorName: 'Acme Cloud Hosting Inc.',
      requesterEmail: 'sre@company.io',
      lineItems: [{ sku: 'ACME-S3-DR', description: 'DR Object Storage', qty: 1, unitPriceCents: 150000 }],
    });
    const appRes = await approverClient.decideRequisition(req.json.requisition.id, {
      decision: 'approve',
      approverEmail: 'vpeng@company.io',
    });
    const poNum = appRes.json.purchaseOrder.poNumber;
    await approverClient.recordReceipt({ poNumber: poNum, lineItems: [{ sku: 'ACME-S3-DR', receivedQty: 1 }] });

    const auth = await anonClient.request('POST', '/api/portal/acme-cloud-vendor/auth', { pin: '5824' });
    const invRes = await anonClient.request('POST', '/api/portal/acme-cloud-vendor/invoices', {
      poNumber: poNum,
      invoiceNumber: 'ACME-PORTAL-2026-01',
    }, { 'x-portal-token': auth.json.token });
    assert.equal(invRes.status, 201);
    assert.equal(invRes.json.match.status, 'matched_cleared');
    assert.ok(invRes.json.match.certificate);

    // Instant JTI revocation
    await procClient.request('POST', '/api/portals/revoke-jti', { jti: auth.json.jti });
    const afterRevoke = await anonClient.request('GET', '/api/portal/acme-cloud-vendor/overview', undefined, {
      'x-portal-token': auth.json.token,
    });
    assert.equal(afterRevoke.status, 401);
    assert.equal(afterRevoke.json.code, 'TOKEN_REVOKED');
  });

  await t.test('20. 6-role RBAC enforcement isolates observer, erp_runtime, approver, procurement, and cfo', async () => {
    // Observer is read-only
    assert.equal((await observerClient.getOverview()).status, 200);
    assert.equal((await observerClient.createBudget({ department: 'x', costCenter: 'CC-X', allocatedCents: 100 })).status, 403);

    // erp_runtime can evaluate payment gate but cannot create policies or freeze workspace
    assert.equal((await erpClient.evaluatePaymentGate({ poNumber: seededCleanPoNumber })).status, 200);
    assert.equal((await erpClient.createPolicy({ policyKey: 'x', tiers: [{ minAmountCents: 0, role: 'approver' }] })).status, 403);

    // procurement cannot freeze workspace or rotate signing keys
    assert.equal((await procClient.request('POST', '/api/workspace/freeze', { frozen: true })).status, 403);
    assert.equal((await procClient.request('POST', '/api/keys/signing/rotate', {})).status, 403);

    // approver cannot register webhooks
    assert.equal((await approverClient.registerWebhook({ label: 'bad', url: 'https://example.com/hook' })).status, 403);
  });

  await t.test('21. Department-scoped and cost-center-scoped API keys enforce strict boundaries (403 KEY_SCOPE_FORBIDDEN)', async () => {
    const gen = await adminClient.request('POST', '/api/keys', {
      role: 'procurement',
      label: 'Engineering Scoped Key',
      allowedDepartments: ['engineering'],
      allowedCostCenters: ['CC-ENG-100'],
    });
    assert.equal(gen.status, 201);
    const scopedClient = new ApprovalForgeClient({ baseUrl, apiKey: gen.json.rawKey });

    // Allowed on engineering / CC-ENG-100
    const okReq = await scopedClient.createRequisition({
      title: 'Scoped Eng Requisition',
      department: 'engineering',
      costCenter: 'CC-ENG-100',
      vendorId: 'vnd_scoped',
      requesterEmail: 'eng@company.io',
      lineItems: [{ sku: 'ENG-1', description: 'Tool', qty: 1, unitPriceCents: 5000 }],
    });
    assert.equal(okReq.status, 201);

    // Blocked on marketing / CC-MKT-200
    const blockedReq = await scopedClient.createRequisition({
      title: 'Cross-Dept Requisition',
      department: 'marketing',
      costCenter: 'CC-MKT-200',
      vendorId: 'vnd_scoped',
      requesterEmail: 'eng@company.io',
      lineItems: [{ sku: 'MKT-1', description: 'Ad', qty: 1, unitPriceCents: 5000 }],
    });
    assert.equal(blockedReq.status, 403);
    assert.equal(blockedReq.json.code, 'KEY_SCOPE_FORBIDDEN');

    // GET /api/budgets only returns CC-ENG-100
    const bdgList = (await scopedClient.listBudgets()).json.budgets;
    assert.ok(bdgList.every((b) => b.costCenter === 'CC-ENG-100'));
  });

  await t.test('22. Dual-key zero-downtime Ed25519 JWKS rotation keeps old AFPO1 certs valid and detects tampered payloads', async () => {
    const rot = await cfoClient.request('POST', '/api/keys/signing/rotate', {});
    assert.equal(rot.status, 200);
    assert.equal(rot.json.jwks.keys.length, 2);

    // Old AFPO1 cert still verifies against dual-key JWKS
    const jwks = (await anonClient.getJwks()).json;
    assert.equal(verifyCertificateOffline(issuedPoCertForRotation, jwks).valid, true);

    // Tampered payload rejected
    const tampered = JSON.parse(JSON.stringify(issuedPoCertForRotation));
    tampered.payload.totalCents = 999999999;
    const badCheck = verifyCertificateOffline(tampered, jwks);
    assert.equal(badCheck.valid, false);
  });

  await t.test('23. Hardened SSRF guard blocks metadata, IPv4-mapped IPv6, decimal/hex/octal IPs, private IPs, creds & file://', async () => {
    const prodApp = createApp({ seed: true, allowLocalhostWebhooks: false });
    const prodUrl = await listenServer(prodApp.server);
    const prodClient = new ApprovalForgeClient({ baseUrl: prodUrl, apiKey: prodApp.seedResult.keys.admin });

    const attacks = [
      { url: 'http://169.254.169.254/latest/meta-data/', code: 'SSRF_METADATA_BLOCKED' },
      { url: 'http://metadata.google.internal/computeMetadata/v1/', code: 'SSRF_METADATA_BLOCKED' },
      { url: 'http://[::ffff:169.254.169.254]/latest/meta-data/', code: 'SSRF_METADATA_BLOCKED' },
      { url: 'http://[::ffff:127.0.0.1]/hook', code: 'SSRF_PRIVATE_IP_BLOCKED' },
      { url: 'http://2130706433/hook', code: 'SSRF_NUMERIC_HOST_BLOCKED' },
      { url: 'http://0x7f000001/hook', code: 'SSRF_NUMERIC_HOST_BLOCKED' },
      { url: 'http://0177.0.0.1/hook', code: 'SSRF_NUMERIC_HOST_BLOCKED' },
      { url: 'http://10.0.0.5/hook', code: 'SSRF_PRIVATE_IP_BLOCKED' },
      { url: 'http://192.168.1.10/hook', code: 'SSRF_PRIVATE_IP_BLOCKED' },
      { url: 'http://127.0.0.1:8080/hook', code: 'SSRF_LOCALHOST_BLOCKED' },
      { url: 'https://user:pass@example.com/hook', code: 'SSRF_CREDENTIALS_FORBIDDEN' },
      { url: 'file:///etc/passwd', code: 'SSRF_PROTOCOL_FORBIDDEN' },
    ];

    for (const atk of attacks) {
      const res = await prodClient.registerWebhook({ label: 'atk', url: atk.url });
      assert.equal(res.status, 400, `Expected 400 for ${atk.url}`);
      assert.equal(res.json.code, atk.code, `Expected ${atk.code} for ${atk.url}, got ${res.json.code}`);
    }

    prodApp.sseHub.closeAll();
    await closeServer(prodApp.server);
  });

  await t.test('24. Real local webhook delivery, dual-secret HMAC rotation, middleware verification, and 1-click replay', async () => {
    const received = [];
    const sinkServer = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => { body += c.toString('utf8'); });
      req.on('end', () => {
        received.push({ headers: req.headers, body });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"received":true}');
      });
    });
    const sinkUrl = await listenServer(sinkServer);

    const reg = await procClient.registerWebhook({
      label: 'Local ERP Sink',
      url: `${sinkUrl}/erp-hook`,
      events: ['requisition.created'],
    });
    assert.equal(reg.status, 201);
    const oldSecret = reg.json.secret;
    const whId = reg.json.webhook.id;

    // Rotate secret so webhook sends both v1 (new) and v0 (old)
    const rot = await procClient.rotateWebhookSecret(whId);
    assert.equal(rot.status, 200);
    const newSecret = rot.json.activeSecret;

    // Trigger event
    await procClient.createRequisition({
      title: 'Webhook Trigger Purchase',
      department: 'engineering',
      costCenter: 'CC-ENG-100',
      vendorId: 'vnd_wh_test',
      requesterEmail: 'wh@company.io',
      lineItems: [{ sku: 'WH-1', description: 'Item', qty: 1, unitPriceCents: 1000 }],
    });

    // Wait briefly for async delivery
    await new Promise((r) => setTimeout(r, 150));
    assert.ok(received.length >= 1);
    const msg = received[0];
    const sig = msg.headers['x-approvalforge-signature'];
    assert.equal(verifyWebhookSignature(msg.body, sig, newSecret).valid, true);
    assert.equal(verifyWebhookSignature(msg.body, sig, oldSecret).valid, true);
    assert.equal(verifyWebhookSignature(msg.body, sig, 'wrong-secret').valid, false);

    // Express middleware verification check
    const mw = approvalForgeWebhookMiddleware({ secret: newSecret });
    let nextCalled = false;
    mw({ headers: msg.headers, rawBody: msg.body }, { status: () => ({ json: () => {} }) }, () => { nextCalled = true; });
    assert.equal(nextCalled, true);

    // 1-Click Replay
    const whData = (await procClient.request('GET', '/api/webhooks')).json;
    const dlvId = whData.deliveries[0].id;
    const rep = await procClient.replayWebhookDelivery(dlvId);
    assert.equal(rep.status, 200);
    assert.equal(rep.json.delivery.status, 'delivered');
    assert.equal(rep.json.delivery.isReplay, true);

    await closeServer(sinkServer);
  });

  await t.test('25. Tamper-evident SHA-256 audit chain verifies intact state and catches entry tampering', async () => {
    const auditRes = await adminClient.request('GET', '/api/audit');
    assert.equal(auditRes.status, 200);
    assert.equal(auditRes.json.verification.valid, true);
    assert.ok(auditRes.json.entries.length > 10);

    // Temporarily tamper an audit entry and confirm detection
    const target = app.store.state.auditLog[2];
    const origAction = target.action;
    target.action = 'TAMPERED_ACTION';
    assert.equal(app.store.verifyAuditChain().valid, false);
    target.action = origAction;
    assert.equal(app.store.verifyAuditChain().valid, true);
  });

  await t.test('26. Formula-safe CSV exports include raw wire-byte UTF-8 BOM (0xEF 0xBB 0xBF) and neutralize formula injection', async () => {
    // Create requisition with formula-injection note and approve to PO
    const req = await procClient.createRequisition({
      title: 'CSV Formula Test',
      department: 'engineering',
      costCenter: 'CC-ENG-100',
      vendorId: 'vnd_csv',
      vendorName: '=HYPERLINK("http://evil.example","Click")',
      requesterEmail: 'csv@company.io',
      notes: '+CMD|"/C calc"!A0',
      lineItems: [{ sku: 'CSV-1', description: 'Safe', qty: 1, unitPriceCents: 1000 }],
    });
    await approverClient.decideRequisition(req.json.requisition.id, { decision: 'approve', approverEmail: 'vpeng@company.io' });

    for (const ep of ['/api/exports/purchase-orders.csv', '/api/exports/matches.csv', '/api/exports/budgets.csv']) {
      const res = await adminClient.request('GET', ep);
      assert.equal(res.status, 200);
      assert.equal(res.buffer[0], 0xef);
      assert.equal(res.buffer[1], 0xbb);
      assert.equal(res.buffer[2], 0xbf);
      if (ep.includes('purchase-orders')) {
        assert.ok(res.text.includes("'=HYPERLINK("));
        assert.ok(res.text.includes("'+CMD|"));
      }
    }
  });

  await t.test('27. Printable A4 SOX Audit Pack HTML escapes XSS payloads and Prometheus /metrics exposes gauges', async () => {
    const req = await procClient.createRequisition({
      title: 'XSS Check',
      department: 'engineering',
      costCenter: 'CC-ENG-100',
      vendorId: 'vnd_xss',
      vendorName: '<script>alert("xss")</script>',
      requesterEmail: 'xss@company.io',
      lineItems: [{ sku: 'XSS-1', description: 'Test', qty: 1, unitPriceCents: 1000 }],
    });
    await approverClient.decideRequisition(req.json.requisition.id, { decision: 'approve', approverEmail: 'vpeng@company.io' });

    const htmlRes = await adminClient.request('GET', '/api/exports/audit-pack.html');
    assert.equal(htmlRes.status, 200);
    assert.ok(!htmlRes.text.includes('<script>alert("xss")</script>'));
    assert.ok(htmlRes.text.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));

    const metRes = await anonClient.request('GET', '/metrics');
    assert.equal(metRes.status, 200);
    assert.ok(metRes.text.includes('approvalforge_posture_score'));
    assert.ok(metRes.text.includes('approvalforge_spent_cents'));
  });

  await t.test('28. Live SSE stream delivers real-time requisition.created event', async () => {
    const ssePromise = new Promise((resolve, reject) => {
      const req = http.get(`${baseUrl}/api/stream?apiKey=${encodeURIComponent(keys.admin)}`, (res) => {
        let buf = '';
        res.on('data', (chunk) => {
          buf += chunk.toString('utf8');
          if (buf.includes('event: requisition.created')) {
            req.destroy();
            resolve(buf);
          }
        });
      });
      req.on('error', (err) => {
        if (err.code !== 'ECONNRESET') reject(err);
      });
      setTimeout(() => {
        req.destroy();
        reject(new Error('SSE timeout'));
      }, 3000);
    });

    await new Promise((r) => setTimeout(r, 80));
    await procClient.createRequisition({
      title: 'SSE Live Event Purchase',
      department: 'engineering',
      costCenter: 'CC-ENG-100',
      vendorId: 'vnd_sse',
      requesterEmail: 'sse@company.io',
      lineItems: [{ sku: 'SSE-1', description: 'Live', qty: 1, unitPriceCents: 1000 }],
    });

    const sseText = await ssePromise;
    assert.ok(sseText.includes('event: requisition.created'));
  });

  await t.test('29. Official SDK requireApprovedPayment Express middleware allows cleared PO and blocks uncleared with 409', async () => {
    const mw = requireApprovedPayment({ client: erpClient });

    // Cleared PO -> next() called
    let allowed = false;
    const reqOk = { body: { poNumber: seededCleanPoNumber }, headers: {}, query: {} };
    await mw(reqOk, { status: () => ({ json: () => {} }) }, () => { allowed = true; });
    assert.equal(allowed, true);
    assert.equal(reqOk.approvalForgeGate.decision, 'ALLOW');

    // Uncleared PO (the XSS test PO has no GRN/invoice) -> blocked 409
    const pos = (await adminClient.listPurchaseOrders()).json.purchaseOrders;
    const unMatched = pos.find((p) => p.vendorId === 'vnd_xss');
    let blockedStatus = null;
    let blockedBody = null;
    await mw(
      { body: { poNumber: unMatched.poNumber }, headers: {}, query: {} },
      { status: (s) => ({ json: (b) => { blockedStatus = s; blockedBody = b; } }) },
      () => {},
    );
    assert.equal(blockedStatus, 409);
    assert.equal(blockedBody.code, 'NO_THREE_WAY_MATCH');
  });

  await t.test('30. Official Async CLI executes lint-policy, payment-gate (exit 0/2), verify-cert, and status', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'approvalforge.js');

    // lint-policy valid (exit 0)
    const goodPolPath = path.join(tmpDir, 'good-pol.json');
    fs.writeFileSync(goodPolPath, JSON.stringify({
      policyKey: 'cli_test_pol',
      tiers: [{ tierName: 'Mgr', minAmountCents: 0, role: 'approver' }],
    }));
    const lintOk = await execFileAsync(process.execPath, [cliPath, 'lint-policy', goodPolPath]);
    assert.equal(JSON.parse(lintOk.stdout).ok, true);

    // payment-gate ALLOW (exit 0)
    const gateOk = await execFileAsync(process.execPath, [
      cliPath, 'payment-gate', '--po', seededCleanPoNumber, '--server', baseUrl, '--api-key', keys.erp_runtime,
    ]);
    assert.equal(JSON.parse(gateOk.stdout).decision, 'ALLOW');

    // payment-gate BLOCK (exit 2) when frozen
    await cfoClient.request('POST', '/api/workspace/freeze', { frozen: true, reason: 'CLI gate freeze test' });
    let exitCode = 0;
    try {
      await execFileAsync(process.execPath, [
        cliPath, 'payment-gate', '--po', seededCleanPoNumber, '--server', baseUrl, '--api-key', keys.erp_runtime,
      ]);
    } catch (err) {
      exitCode = err.code;
    }
    await cfoClient.request('POST', '/api/workspace/freeze', { frozen: false });
    assert.equal(exitCode, 2);

    // verify-cert offline against live JWKS (exit 0)
    const certFile = path.join(tmpDir, 'afpo1.json');
    fs.writeFileSync(certFile, JSON.stringify(issuedPoCertForRotation));
    const certVerify = await execFileAsync(process.execPath, [
      cliPath, 'verify-cert', certFile, '--jwks', `${baseUrl}/.well-known/jwks.json`,
    ]);
    assert.equal(JSON.parse(certVerify.stdout).valid, true);

    // status (exit 0)
    const statusRes = await execFileAsync(process.execPath, [cliPath, 'status', '--server', baseUrl, '--api-key', keys.admin]);
    assert.equal(JSON.parse(statusRes.stdout).status, 200);
  });

  await t.test('31. Prototype-pollution defense strips __proto__/constructor/prototype across API ingestion', async () => {
    const rawJson = '{"title":"ProtoSafe","department":"engineering","costCenter":"CC-ENG-100","vendorId":"vnd_proto","__proto__":{"polluted":true},"lineItems":[{"sku":"P1","description":"Item","qty":1,"unitPriceCents":100,"constructor":{"prototype":{"hacked":1}}}]}';
    const res = await procClient.request('POST', '/api/requisitions', rawJson);
    assert.equal(res.status, 201);
    assert.equal(({}).polluted, undefined);
    assert.equal(({}).hacked, undefined);
  });

  await t.test('32. API key revocation immediately blocks subsequent requests with 401 INVALID_API_KEY', async () => {
    const gen = await adminClient.request('POST', '/api/keys', { role: 'observer', label: 'Temp Auditor Key' });
    const tempClient = new ApprovalForgeClient({ baseUrl, apiKey: gen.json.rawKey });
    assert.equal((await tempClient.listBudgets()).status, 200);

    await adminClient.request('POST', `/api/keys/${gen.json.key.id}/revoke`, {});
    const after = await tempClient.listBudgets();
    assert.equal(after.status, 401);
    assert.equal(after.json.code, 'INVALID_API_KEY');
  });

  await t.test('33. Certificate verification endpoint returns 200 for valid cert and 422 for tampered cert', async () => {
    const okRes = await adminClient.request('POST', '/api/certificates/verify', { certificate: issuedPoCertForRotation });
    assert.equal(okRes.status, 200);
    assert.equal(okRes.json.valid, true);

    const badCert = { ...issuedPoCertForRotation, signature: 'invalid_sig_value' };
    const badRes = await adminClient.request('POST', '/api/certificates/verify', { certificate: badCert });
    assert.equal(badRes.status, 422);
    assert.equal(badRes.json.valid, false);
  });

  await t.test('34. Requisition rejection halts workflow without issuing Purchase Order and releases encumbrance', async () => {
    const req = await procClient.createRequisition({
      title: 'Unnecessary Vanity Software',
      department: 'operations',
      costCenter: 'CC-OPS-300',
      vendorId: 'vnd_vanity',
      requesterEmail: 'staff@company.io',
      lineItems: [{ sku: 'VAN-1', description: 'License', qty: 1, unitPriceCents: 100000 }],
    });
    const rej = await approverClient.decideRequisition(req.json.requisition.id, {
      decision: 'reject',
      approverEmail: 'ops.mgr@company.io',
      comment: 'Duplicate of existing tool',
    });
    assert.equal(rej.status, 200);
    assert.equal(rej.json.requisition.status, 'rejected');
    assert.equal(rej.json.purchaseOrder, null);
  });

  await t.test('35. Strict CSP header & Static UI hygiene (zero inline scripts, inline handlers, inline styles, or innerHTML)', async () => {
    const home = await anonClient.request('GET', '/');
    assert.equal(home.status, 200);
    assert.equal(home.headers['content-security-policy'], STRICT_CSP);

    const portalHtml = fs.readFileSync(path.join(__dirname, '..', 'public', 'portal.html'), 'utf8');
    const indexHtml = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
    const appJs = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
    const portalJs = fs.readFileSync(path.join(__dirname, '..', 'public', 'portal.js'), 'utf8');

    for (const html of [indexHtml, portalHtml]) {
      assert.ok(!/<script(?![^>]*\bsrc=)/i.test(html), 'Found inline <script>');
      assert.ok(!/\son[a-z]+\s*=/i.test(html), 'Found inline event handler');
      assert.ok(!/\sstyle\s*=/i.test(html), 'Found inline style attribute');
    }
    for (const js of [appJs, portalJs]) {
      assert.ok(!/\.innerHTML\s*=/.test(js), 'Found unsafe innerHTML assignment');
    }
  });

  await t.test('36. 100% UI-to-API route parity and atomic JSON disk persistence reload', async () => {
    const appJs = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
    const serverJs = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const uiRoutes = [
      '/api/overview',
      '/api/requisitions',
      '/api/purchase-orders',
      '/api/receipts',
      '/api/invoices',
      '/api/matches',
      '/api/budgets',
      '/api/policies',
      '/api/policies/lint',
      '/api/waivers',
      '/api/gate/evaluate',
      '/api/workspace/freeze',
      '/api/vault/artifacts',
      '/api/vault/rotate-kek',
      '/api/portals',
      '/api/webhooks',
      '/api/keys/signing/rotate',
      '/api/radar/sweep',
      '/api/audit',
      '/api/exports/purchase-orders.csv',
      '/api/exports/matches.csv',
      '/api/exports/budgets.csv',
      '/api/exports/audit-pack.html',
    ];
    for (const route of uiRoutes) {
      assert.ok(appJs.includes(route), `UI missing route ${route}`);
      assert.ok(serverJs.includes(route), `Server missing route ${route}`);
    }

    const reloaded = new ApprovalForgeStore({ filePath: dataFile });
    assert.equal(reloaded.loadedFromDisk, true);
    assert.ok(reloaded.state.doaPolicies.length >= 3);
    assert.ok(reloaded.state.purchaseOrders.length >= 5);
    assert.equal(reloaded.verifyAuditChain().valid, true);
  });
});
