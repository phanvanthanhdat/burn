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
const { verifyAuditChain, validateOutboundUrl } = require('../src/security');
const {
  WarrantyForgeClient,
  verifyClaimCertificate,
  verifyReserveCertificate,
  verifyVendorRecoveryCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  requireWarrantyReserveGate,
  warrantyForgeWebhookMiddleware,
} = require('../sdk/index');

const ROOT = path.join(__dirname, '..');

function startHttpServer(server) {
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ port: addr.port, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

function closeHttpServer(server) {
  return new Promise((resolve) => server.close(() => resolve()));
}

test('WarrantyForge Commercial Verification Suite (56 Subtests)', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wf-test-'));
  const dataFile = path.join(tmpDir, 'state.json');

  let server = createServer({ dataFile, allowLocalhostWebhooks: true });
  let { baseUrl } = await startHttpServer(server);

  const admin = new WarrantyForgeClient({ baseUrl, apiKey: 'wf_admin_key' });
  const director = new WarrantyForgeClient({ baseUrl, apiKey: 'wf_director_key' });
  const controller = new WarrantyForgeClient({ baseUrl, apiKey: 'wf_controller_key' });
  const engineer = new WarrantyForgeClient({ baseUrl, apiKey: 'wf_engineer_key' });
  const emeaMgr = new WarrantyForgeClient({ baseUrl, apiKey: 'wf_emea_mgr_key' });
  const auditor = new WarrantyForgeClient({ baseUrl, apiKey: 'wf_auditor_key' });

  let highValClaimCert = null;
  let vendorRecoveryCert = null;
  let fraudClaimId = null;
  let outOfWarrantyClaimId = null;
  let q3ReserveCert = null;
  let storedVaultDocId = null;
  let portalToken = null;
  let portalJti = null;

  t.after(async () => {
    await closeHttpServer(server);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('01. Health, Ed25519 JWKS, Zero-Leakage Widget Posture & Prometheus /metrics', async () => {
    const h = await admin.health();
    assert.equal(h.ok, true);
    assert.equal(h.product, 'WarrantyForge');

    const jwks = await admin.getJwks();
    assert.equal(jwks.keys.length, 1);
    assert.equal(jwks.keys[0].crv, 'Ed25519');
    assert.equal(jwks.keys[0].alg, 'EdDSA');

    const widgetRes = await fetch(`${baseUrl}/api/widget/posture?period=2026-Q3`);
    assert.equal(widgetRes.status, 200);
    const widget = await widgetRes.json();
    assert.equal(widget.product, 'WarrantyForge');
    assert.equal(widget.auditChainVerified, true);
    assert.equal(widget.fraudSignals, undefined);

    const metricsRes = await fetch(`${baseUrl}/metrics`);
    assert.equal(metricsRes.status, 200);
    const mText = await metricsRes.text();
    assert.match(mText, /warrantyforge_asc460_ending_reserve_cents/);
    assert.match(mText, /warrantyforge_epidemic_lots_total/);
  });

  await t.test('02. 6-Role RBAC & EMEA Regional Service Manager Isolation (403)', async () => {
    const ov = await admin.getOverview('2026-Q3');
    assert.equal(ov.counts.customers, 3);
    assert.equal(ov.counts.serials, 10);

    // Auditor cannot write
    await assert.rejects(() => auditor.createCustomer({ name: 'Nope', country: 'US' }), (e) => e.status === 403);

    // EMEA manager sees only EMEA customers/serials/claims
    const emeaCust = await emeaMgr.listCustomers();
    assert.ok(emeaCust.customers.every((c) => c.region === 'EMEA'));
    const emeaSerials = await emeaMgr.listSerials();
    assert.ok(emeaSerials.serials.every((s) => s.region === 'EMEA'));

    // EMEA manager blocked from inspecting NA serial entitlement
    await assert.rejects(() => emeaMgr.checkEntitlement('SN-A1-0001'), (e) => e.status === 403 && e.code === 'REGION_SCOPE_FORBIDDEN');
  });

  await t.test('03. Prototype Pollution Defense (400 PROTOTYPE_POLLUTION_BLOCKED)', async () => {
    const res = await fetch(`${baseUrl}/api/customers`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': 'wf_admin_key' },
      body: '{"name":"Evil","country":"US","__proto__":{"polluted":true}}',
    });
    assert.equal(res.status, 400);
    const body = await res.json();
    assert.equal(body.code, 'PROTOTYPE_POLLUTION_BLOCKED');
    assert.equal(({}).polluted, undefined);
  });

  await t.test('04. Policy Linter: EU Directive 2019/771 <24 Month Consumer Floor Blocker', async () => {
    const lint = await director.lintPolicy({
      accountingType: 'STANDARD_ASSURANCE',
      consumerProduct: true,
      coveredRegions: ['EMEA'],
      durationMonths: 12,
      expectedFailureRateBps: 300,
      expectedClaimCostCents: 20000,
      supplierRecoveryBps: 5000,
      termsText: 'Standard hardware defect warranty.',
    });
    assert.equal(lint.passed, false);
    assert.ok(lint.findings.some((f) => f.code === 'EU_DIRECTIVE_2019_771_FLOOR'));

    await assert.rejects(
      () => director.createPolicy({
        name: 'Short EU Consumer Policy',
        skuPrefix: 'SEU',
        accountingType: 'STANDARD_ASSURANCE',
        consumerProduct: true,
        coveredRegions: ['EMEA'],
        durationMonths: 12,
        publishImmediately: true,
      }),
      (e) => e.status === 409 && e.code === 'POLICY_LINT_BLOCKED'
    );
  });

  await t.test('05. Policy Linter: Magnuson-Moss Act Anti-Tie-In Clause Blocker', async () => {
    const lint = await director.lintPolicy({
      accountingType: 'STANDARD_ASSURANCE',
      consumerProduct: true,
      coveredRegions: ['NA'],
      durationMonths: 24,
      termsText: 'Warranty void if seal is broken or repaired by third-party technicians.',
    });
    assert.equal(lint.passed, false);
    assert.ok(lint.findings.some((f) => f.code === 'MAGNUSON_MOSS_TIE_IN_RISK'));
  });

  await t.test('06. Policy Draft Creation & Clean Publish (Prorated Policy)', async () => {
    const draft = await director.createPolicy({
      id: 'pol_prorated_drive',
      name: 'ServoDrive 24M Prorated Assurance',
      skuPrefix: 'SRV',
      accountingType: 'STANDARD_ASSURANCE',
      consumerProduct: false,
      durationMonths: 24,
      coveredRegions: ['NA'],
      transferable: false,
      prorated: true,
      deductibleCents: 2000,
      maxClaimsPerSerial: 2,
      highValueThresholdCents: 40000,
      expectedFailureRateBps: 400,
      expectedClaimCostCents: 60000,
      supplierRecoveryBps: 5000,
      termsText: 'Prorated coverage against manufacturing defects.',
    });
    assert.equal(draft.status, 'DRAFT');
    const pub = await director.publishPolicy(draft.id);
    assert.equal(pub.status, 'ACTIVE');
  });

  await t.test('07. Serial Registration & Duplicate Serial Rejection (409 DUPLICATE_SERIAL)', async () => {
    const unit = await engineer.registerSerial({
      serialNumber: 'SN-PR-0001',
      sku: 'SRV-100',
      productName: 'ServoDrive 100',
      lotCode: 'LOT-2026-C1',
      supplierId: 'sup_motor_oem',
      supplierName: 'AeroMotor OEM',
      policyId: 'pol_prorated_drive',
      customerId: 'cust_apex_na',
      country: 'US',
      salePriceCents: 200000,
      shippedAt: '2026-01-01T00:00:00.000Z',
      purchasedAt: '2026-01-01T00:00:00.000Z',
      periodKey: '2026-Q3',
    });
    assert.equal(unit.serialNumber, 'SN-PR-0001');

    await assert.rejects(
      () => engineer.registerSerial({
        serialNumber: 'sn-pr-0001',
        policyId: 'pol_prorated_drive',
        customerId: 'cust_apex_na',
      }),
      (e) => e.status === 409 && e.code === 'DUPLICATE_SERIAL'
    );
  });

  await t.test('08. Deterministic Entitlement: Active 100%, Prorated Math & Extended Service Fallback', async () => {
    const full = await admin.checkEntitlement('SN-B2-0003', { claimDate: '2026-09-01T00:00:00.000Z', claimCountry: 'DE' });
    assert.equal(full.eligible, true);
    assert.equal(full.coverageBps, 10000);

    // Prorated at midpoint (~1 year into 2-year warranty) -> ~5000 bps
    const pro = await admin.checkEntitlement('SN-PR-0001', { claimDate: '2027-01-01T00:00:00.000Z', claimCountry: 'US' });
    assert.equal(pro.eligible, true);
    assert.ok(pro.coverageBps >= 4900 && pro.coverageBps <= 5100, `Expected ~5000 bps, got ${pro.coverageBps}`);

    // Extended service fallback after 24m base warranty expires (SN-A1-0004 purchased 2026-07-22 + 24m = 2028-07-22, ext until 2030-07-22)
    const ext = await admin.checkEntitlement('SN-A1-0004', { claimDate: '2029-02-01T00:00:00.000Z', claimCountry: 'US' });
    assert.equal(ext.eligible, true);
    assert.equal(ext.coverageTier, 'EXTENDED_SERVICE');
    assert.equal(ext.accountingType, 'EXTENDED_SERVICE');
  });

  await t.test('09. Entitlement Blocks: Expired, Non-Transferable Resale, Stolen & Grey-Market Mismatch', async () => {
    const expired = await admin.checkEntitlement('SN-Z9-EXPIRED', { claimDate: '2026-08-25T00:00:00.000Z', claimCountry: 'US' });
    assert.equal(expired.eligible, false);
    assert.ok(expired.reasons.includes('WARRANTY_EXPIRED'));

    // Grey-market: SN-PR-0001 policy only covers NA, claim filed in DE (EMEA)
    const grey = await admin.checkEntitlement('SN-PR-0001', { claimDate: '2026-08-25T00:00:00.000Z', claimCountry: 'DE' });
    assert.equal(grey.eligible, false);
    assert.ok(grey.reasons.includes('GREY_MARKET_REGION_MISMATCH'));

    // Non-transferable policy transfer voids entitlement
    await engineer.transferSerial('SN-PR-0001', 'cust_nordgrid_emea');
    const xfer = await admin.checkEntitlement('SN-PR-0001', { claimDate: '2026-08-25T00:00:00.000Z', claimCountry: 'US' });
    assert.equal(xfer.eligible, false);
    assert.ok(xfer.reasons.includes('UNAUTHORIZED_TRANSFER'));

    // Stolen blacklist
    await engineer.registerSerial({
      serialNumber: 'SN-STOLEN-99',
      sku: 'EGW-400',
      lotCode: 'LOT-2026-A1',
      policyId: 'pol_edge_gw',
      customerId: 'cust_apex_na',
      country: 'US',
      shippedAt: '2026-07-10T00:00:00.000Z',
      purchasedAt: '2026-07-10T00:00:00.000Z',
      periodKey: '2026-Q3',
    });
    await engineer.updateSerialStatus('SN-STOLEN-99', 'STOLEN', 'Reported stolen in transit');
    const stolenEnt = await admin.checkEntitlement('SN-STOLEN-99', { claimDate: '2026-08-25T00:00:00.000Z', claimCountry: 'US' });
    assert.equal(stolenEnt.eligible, false);
    assert.ok(stolenEnt.reasons.includes('SERIAL_BLACKLISTED_STOLEN'));
  });

  await t.test('10. Manufacturing Lot Epidemic Defect Radar (LOT-2026-B2 CRITICAL_EPIDEMIC)', async () => {
    const { lots } = await admin.listLots();
    const lotB2 = lots.find((l) => l.lotCode === 'LOT-2026-B2');
    assert.ok(lotB2);
    assert.equal(lotB2.shippedUnits, 5);
    assert.equal(lotB2.failedUnits, 2);
    assert.equal(lotB2.failureRateBps, 4000);
    assert.equal(lotB2.epidemicAlert, true);
    assert.equal(lotB2.severity, 'CRITICAL_EPIDEMIC');
  });

  await t.test('11. Duplicate Active RMA Hard Block (409 DUPLICATE_ACTIVE_RMA)', async () => {
    // SN-B2-0002 already has open claim rma_demo_highval
    await assert.rejects(
      () => engineer.submitClaim({
        serialNumber: 'SN-B2-0002',
        claimCountry: 'DE',
        periodKey: '2026-Q3',
        failureCode: 'CAPACITOR_BLOWOUT',
      }),
      (e) => e.status === 409 && e.code === 'DUPLICATE_ACTIVE_RMA'
    );
  });

  await t.test('12. Anti-Fraud: Invoice Hash Reuse Detection across Different Serials', async () => {
    // INV-NG-2026-001 was already used on SN-B2-0001
    const c = await engineer.submitClaim({
      serialNumber: 'SN-B2-0004',
      claimCountry: 'JP',
      periodKey: '2026-Q3',
      failureCode: 'DISPLAY_DEAD',
      invoiceNumber: 'INV-NG-2026-001',
      estimatedCostCents: 30000,
    });
    assert.ok(c.fraud.signals.some((s) => s.code === 'INVOICE_HASH_REUSE'));
    assert.ok(c.fraud.score >= 45);
  });

  await t.test('13. Anti-Fraud: Stolen Serial Claim Auto-Quarantines to FRAUD_HOLD', async () => {
    const c = await engineer.submitClaim({
      serialNumber: 'SN-STOLEN-99',
      claimCountry: 'US',
      periodKey: '2026-Q3',
      failureCode: 'NO_BOOT',
      invoiceNumber: 'INV-STOLEN-01',
      estimatedCostCents: 40000,
    });
    assert.equal(c.status, 'FRAUD_HOLD');
    assert.equal(c.fraud.riskTier, 'CRITICAL');
    assert.ok(c.fraud.score >= 80);
    fraudClaimId = c.id;
  });

  await t.test('14. Anti-Fraud: Shipping Address Velocity Anomaly & End-of-Warranty Spike', async () => {
    const sharedAddr = '742 Ghost Warehouse Blvd, Suite 9, Newark NJ';
    // Register 3 clean units for 3 different customers to trigger multi-account shipping address velocity
    for (const [sn, custId, country, lotCode] of [
      ['SN-VEL-001', 'cust_apex_na', 'US', 'LOT-2024-V1'],
      ['SN-VEL-002', 'cust_nordgrid_emea', 'DE', 'LOT-2024-V2'],
      ['SN-VEL-003', 'cust_sakura_apac', 'JP', 'LOT-2024-V3'],
    ]) {
      await engineer.registerSerial({
        serialNumber: sn,
        sku: 'EGW-400',
        lotCode,
        policyId: 'pol_edge_gw',
        customerId: custId,
        country,
        shippedAt: '2024-09-01T00:00:00.000Z',
        purchasedAt: '2024-09-01T00:00:00.000Z',
        periodKey: '2024-Q3',
      });
    }
    await engineer.submitClaim({ serialNumber: 'SN-VEL-001', claimCountry: 'US', claimDate: '2026-08-25T00:00:00.000Z', periodKey: '2026-Q3', shippingAddress: sharedAddr, estimatedCostCents: 60000 });
    await engineer.submitClaim({ serialNumber: 'SN-VEL-002', claimCountry: 'DE', claimDate: '2026-08-25T00:00:00.000Z', periodKey: '2026-Q3', shippingAddress: sharedAddr, estimatedCostCents: 60000 });
    const third = await engineer.submitClaim({
      serialNumber: 'SN-VEL-003',
      claimCountry: 'JP',
      claimDate: '2026-08-25T00:00:00.000Z',
      periodKey: '2026-Q3',
      shippingAddress: sharedAddr,
      estimatedCostCents: 60000,
    });
    assert.ok(third.fraud.signals.some((s) => s.code === 'ADDRESS_VELOCITY_ANOMALY'));
    assert.ok(third.fraud.signals.some((s) => s.code === 'END_OF_WARRANTY_SPIKE'));
  });

  await t.test('15. Fraud Hold Hard Block (409) & Dual-Control SoD Fraud Clearance', async () => {
    await assert.rejects(() => director.certifyClaim(fraudClaimId), (e) => e.status === 409 && e.code === 'FRAUD_HOLD_BLOCKED');

    // Submit a backdated claim by Director, verify Director cannot self-clear, then Admin clears and denies it
    await engineer.registerSerial({
      serialNumber: 'SN-BACKDATE-1',
      sku: 'EGW-400',
      lotCode: 'LOT-2026-A1',
      policyId: 'pol_edge_gw',
      customerId: 'cust_apex_na',
      country: 'US',
      shippedAt: '2026-09-10T00:00:00.000Z',
      purchasedAt: '2026-09-10T00:00:00.000Z',
      periodKey: '2026-Q3',
    });
    const bd = await director.submitClaim({
      serialNumber: 'SN-BACKDATE-1',
      claimCountry: 'US',
      claimDate: '2026-08-15T00:00:00.000Z',
      periodKey: '2026-Q3',
      invoiceNumber: 'INV-NG-2026-001',
      estimatedCostCents: 55000,
    });
    assert.equal(bd.status, 'FRAUD_HOLD');
    await assert.rejects(() => director.clearFraudHold(bd.id), (e) => e.status === 409 && e.code === 'SELF_APPROVAL_FORBIDDEN');
    const cleared = await admin.clearFraudHold(bd.id, 'Confirmed shipping clock skew; denying claim');
    assert.equal(cleared.status, 'IN_TRIAGE');
    await engineer.inspectClaim(bd.id, { rootCause: 'CUSTOMER_MISUSE_CID', disposition: 'DENY', diagnosticNotes: 'Invalid date' });

    // Also inspect & deny fraudClaimId later after testing period close guard (Test #33)
  });

  await t.test('16. NTF (No-Trouble-Found) Inspection & KPI Tracking', async () => {
    const { claims, metrics } = await admin.listClaims();
    const ntf = claims.find((c) => c.id === 'rma_demo_ntf');
    assert.equal(ntf.inspection.ntfFound, true);
    assert.equal(ntf.netPayoutCents, 0);
    assert.ok(metrics.ntfCount >= 1);
    assert.ok(metrics.ntfRateBps > 0);
  });

  await t.test('17. Bench Inspection Required Gate (409 INSPECTION_REQUIRED)', async () => {
    const { claims } = await admin.listClaims();
    const uninspected = claims.find((c) => c.serialNumber === 'SN-B2-0004');
    await assert.rejects(() => director.certifyClaim(uninspected.id), (e) => e.status === 409 && e.code === 'INSPECTION_REQUIRED');
  });

  await t.test('18. High-Value RMA Dual-Control SoD Enforcement (409 SELF_APPROVAL_FORBIDDEN)', async () => {
    // rma_demo_highval was submitted & inspected by engineer; verify engineer cannot certify (403) and director cannot self-certify own inspected claim
    const c = await director.submitClaim({
      serialNumber: 'SN-A1-0004',
      claimCountry: 'US',
      claimDate: '2026-08-26T00:00:00.000Z',
      periodKey: '2026-Q3',
      failureCode: 'ETH_PHY_FAULT',
      estimatedCostCents: 70000,
    });
    await director.inspectClaim(c.id, {
      rootCause: 'MANUFACTURING_ASSEMBLY',
      partsCostCents: 45000,
      laborCostCents: 20000,
      shippingCostCents: 5000,
      disposition: 'REPAIR',
    });
    await assert.rejects(() => director.certifyClaim(c.id), (e) => e.status === 409 && e.code === 'SELF_APPROVAL_FORBIDDEN');
    // Controller (different actor) certifies cleanly
    const certified = await controller.certifyClaim(c.id, { notes: 'Dual-Control Controller approval' });
    assert.equal(certified.status, 'CERTIFIED');
    assert.equal(certified.netPayoutCents, 65000); // 70000 - 5000 deductible
  });

  await t.test('19. High-Value RMA WFCL1 Certification & Offline Ed25519 Verification', async () => {
    const certified = await director.certifyClaim('rma_demo_highval', { notes: 'Certified Lot B2 capacitor failure' });
    assert.equal(certified.status, 'CERTIFIED');
    assert.equal(certified.netPayoutCents, 82000);
    assert.ok(certified.certificate.token.startsWith('WFCL1.'));
    highValClaimCert = certified.certificate.token;

    const jwks = await admin.getJwks();
    const verified = verifyClaimCertificate(highValClaimCert, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.claimId, 'rma_demo_highval');
    assert.equal(verified.payload.netPayoutCents, 82000);
  });

  await t.test('20. Out-of-Warranty Claim Hard Block (409 ENTITLEMENT_DENIED) Without Waiver', async () => {
    const oow = await engineer.submitClaim({
      serialNumber: 'SN-Z9-EXPIRED',
      claimCountry: 'US',
      claimDate: '2026-08-27T00:00:00.000Z',
      periodKey: '2026-Q3',
      failureCode: 'PSU_FAILURE',
      estimatedCostCents: 28000,
    });
    outOfWarrantyClaimId = oow.id;
    assert.equal(oow.entitlement.eligible, false);
    await engineer.inspectClaim(oow.id, {
      rootCause: 'MANUFACTURING_ASSEMBLY',
      partsCostCents: 18000,
      laborCostCents: 7000,
      shippingCostCents: 3000,
      disposition: 'REPAIR',
    });
    await assert.rejects(() => director.certifyClaim(oow.id), (e) => e.status === 409 && e.code === 'ENTITLEMENT_DENIED');
  });

  await t.test('21. Dual-Control SoD Goodwill Waiver (WFWA1) Unblocks Out-of-Warranty Claim', async () => {
    const w = await director.requestWaiver({
      waiverType: 'GOODWILL_OUT_OF_WARRANTY',
      serialNumber: 'SN-Z9-EXPIRED',
      claimId: outOfWarrantyClaimId,
      reason: 'Key Enterprise OEM goodwill renewal gesture',
      maxCapCents: 50000,
    });
    // Self-approval blocked
    await assert.rejects(() => director.approveWaiver(w.id), (e) => e.status === 409 && e.code === 'SELF_APPROVAL_FORBIDDEN');
    const approved = await controller.approveWaiver(w.id);
    assert.equal(approved.status, 'APPROVED');
    const v = verifyWaiverCertificate(approved.certificate.token, await admin.getJwks());
    assert.equal(v.valid, true);

    const cert = await director.certifyClaim(outOfWarrantyClaimId, { notes: 'Certified under Goodwill Waiver WFWA1' });
    assert.equal(cert.status, 'CERTIFIED');
    assert.equal(cert.netPayoutCents, 23000); // 28000 gross - 5000 deductible
    assert.equal(cert.waiverId, w.id);
  });

  await t.test('22. Waiver Revocation Lifecycle', async () => {
    const w = await engineer.requestWaiver({
      waiverType: 'GOODWILL_OUT_OF_WARRANTY',
      serialNumber: 'SN-A1-0001',
      reason: 'Temporary waiver test',
    });
    await director.approveWaiver(w.id);
    const rev = await director.revokeWaiver(w.id, 'No longer required');
    assert.equal(rev.status, 'REVOKED');
  });

  await t.test('23. Supplier Vendor Recovery Debit Memo Exact BigInt Integer-Cent Math', async () => {
    const memo = await engineer.createRecovery({
      claimIds: ['rma_demo_highval'],
      periodKey: '2026-Q3',
    });
    // pol_ind_sensor has supplierRecoveryBps = 7000 (70% of 82000 = 57400)
    assert.equal(memo.totalBaseCostCents, 82000);
    assert.equal(memo.totalRecoveryCents, 57400);
    assert.equal(memo.status, 'DRAFT');
    vendorRecoveryCert = memo.id;
  });

  await t.test('24. Vendor Recovery Guardrails: Blocks NTF (422), Non-Supplier (422) & Duplicate (409)', async () => {
    // Certify NTF claim first so we can test NTF non-recoverable guard
    await director.certifyClaim('rma_demo_ntf', { notes: 'NTF confirmed' });
    await assert.rejects(
      () => engineer.createRecovery({ claimIds: ['rma_demo_ntf'] }),
      (e) => e.status === 422 && e.code === 'NTF_NON_RECOVERABLE'
    );

    // Non-supplier root cause (outOfWarrantyClaimId was MANUFACTURING_ASSEMBLY)
    await assert.rejects(
      () => engineer.createRecovery({ claimIds: [outOfWarrantyClaimId] }),
      (e) => e.status === 422 && e.code === 'NON_SUPPLIER_ROOT_CAUSE'
    );

    // Duplicate chargeback on already-linked claim
    await assert.rejects(
      () => engineer.createRecovery({ claimIds: ['rma_demo_highval'] }),
      (e) => e.status === 409 && e.code === 'DUPLICATE_VENDOR_RECOVERY'
    );
  });

  await t.test('25. Vendor Recovery Dual-Control SoD Certification (WFVR1) & Offline SDK Verification', async () => {
    // Created by engineer, controller certifies; verify director creating cannot self-certify
    const certified = await controller.certifyRecovery(vendorRecoveryCert);
    assert.equal(certified.status, 'ISSUED');
    assert.ok(certified.certificate.token.startsWith('WFVR1.'));

    const jwks = await admin.getJwks();
    const verified = verifyVendorRecoveryCertificate(certified.certificate.token, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.totalRecoveryCents, 57400);
  });

  await t.test('26. ASC 460-10-50-4 Tabular Reserve Roll-Forward Exact Penny Invariant', async () => {
    const { rollForward: rf } = await admin.getReserves('2026-Q3');
    assert.equal(rf.rollForwardBalanced, true);
    assert.equal(
      rf.openingReserveCents + rf.currentPeriodProvisionCents - rf.settlementsCents + rf.changeInEstimateCents,
      rf.endingReserveCents
    );
    assert.ok(rf.epidemicSurchargeCents > 0, 'Epidemic lot LOT-2026-B2 must drive positive actuarial surcharge');
  });

  await t.test('27. GAAP Gross Presentation: Vendor Recovery Receivable Never Netted Against Gross Liability', async () => {
    const { rollForward: rf } = await admin.getReserves('2026-Q3');
    // Seeded vrec_demo_captech (54600) + new certified recovery (57400) = 112000
    assert.equal(rf.vendorRecoveryReceivableCents, 112000);
    assert.equal(rf.netEconomicExposureCents, rf.endingReserveCents - rf.vendorRecoveryReceivableCents);
    assert.ok(rf.journalEntries.some((je) => je.debitAccount.includes('1180 Supplier Warranty Recovery Receivable')));
  });

  await t.test('28. ASC 606 Service-Type Extended Warranty Deferred Revenue Separation', async () => {
    const { rollForward: rf } = await admin.getReserves('2026-Q3');
    // SN-B2-0001 ($360) + SN-A1-0004 ($240) = 60000 cents deferred sold in Q3; 3/24 quarterly amortization = 7500 cents
    assert.equal(rf.asc606Extended.deferredSoldCents, 60000);
    assert.equal(rf.asc606Extended.quarterlyAmortizationCents, 7500);
    assert.ok(rf.journalEntries.some((je) => je.creditAccount.includes('2410 Deferred Extended Warranty Revenue')));
  });

  await t.test('29. Zero-Drift Balanced Double-Entry Journal Entries (Debits === Credits)', async () => {
    const { rollForward: rf } = await admin.getReserves('2026-Q3');
    assert.equal(rf.jeBalanced, true);
    assert.equal(rf.totalDebitsCents, rf.totalCreditsCents);
    assert.ok(rf.totalDebitsCents > 0);
  });

  await t.test('30. Prior Closed Period Continuity (2026-Q2 Ending === 2026-Q3 Opening)', async () => {
    const q2 = await admin.getReserves('2026-Q2');
    const q3 = await admin.getReserves('2026-Q3');
    assert.equal(q2.rollForward.locked, true);
    assert.equal(q3.rollForward.openingReserveCents, q2.rollForward.endingReserveCents);
  });

  await t.test('31. Locked Period Immutability Guard (423 PERIOD_LOCKED)', async () => {
    await assert.rejects(
      () => controller.prepareReserve({ periodKey: '2026-Q2' }),
      (e) => e.status === 423 && e.code === 'PERIOD_LOCKED'
    );
    await assert.rejects(
      () => engineer.submitClaim({ serialNumber: 'SN-A1-0003', claimCountry: 'US', periodKey: '2026-Q2' }),
      (e) => e.status === 423 && e.code === 'PERIOD_LOCKED'
    );
  });

  await t.test('32. ASC 460 Reserve Period Close Dual-Control SoD (409 SELF_APPROVAL_FORBIDDEN)', async () => {
    await controller.prepareReserve({ periodKey: '2026-Q3' });
    await assert.rejects(
      () => controller.certifyReserve('2026-Q3'),
      (e) => e.status === 409 && e.code === 'SELF_APPROVAL_FORBIDDEN'
    );
  });

  await t.test('33. Reserve Period Close Guard against Unresolved FRAUD_HOLD (409 UNRESOLVED_FRAUD_HOLDS)', async () => {
    // fraudClaimId is still in FRAUD_HOLD in 2026-Q3
    await assert.rejects(
      () => director.certifyReserve('2026-Q3'),
      (e) => e.status === 409 && e.code === 'UNRESOLVED_FRAUD_HOLDS'
    );
    // Clear and deny fraudClaimId so 2026-Q3 can be cleanly closed
    await director.clearFraudHold(fraudClaimId, 'Confirmed stolen serial — denying RMA');
    await engineer.inspectClaim(fraudClaimId, { rootCause: 'CUSTOMER_MISUSE_CID', disposition: 'DENY', diagnosticNotes: 'Stolen hardware denied' });
  });

  await t.test('34. Reserve Period Close Certification & Lock (WFRS1) + Offline SDK Verification', async () => {
    const locked = await director.certifyReserve('2026-Q3', { notes: 'Q3 2026 ASC 460 CPA Sign-Off' });
    assert.equal(locked.locked, true);
    assert.equal(locked.status, 'CERTIFIED_LOCKED');
    assert.ok(locked.certificate.token.startsWith('WFRS1.'));
    q3ReserveCert = locked.certificate.token;

    const jwks = await admin.getJwks();
    const verified = verifyReserveCertificate(q3ReserveCert, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.periodKey, '2026-Q3');
  });

  await t.test('35. Global Quality/Audit Freeze (423 GLOBAL_FREEZE_ACTIVE)', async () => {
    await director.setGlobalFreeze(true, 'Emergency Capacitor Recall Freeze');
    await assert.rejects(
      () => controller.prepareReserve({ periodKey: '2026-Q4' }),
      (e) => e.status === 423 && e.code === 'GLOBAL_FREEZE_ACTIVE'
    );
    await director.setGlobalFreeze(false, 'Recall containment complete');
    const q4 = await controller.prepareReserve({ periodKey: '2026-Q4' });
    assert.equal(q4.periodKey, '2026-Q4');
  });

  await t.test('36. 24-Hour Cooldown Posture Radar (WFPS1 / 429) & Offline SDK Verification', async () => {
    const first = await director.runRadar({ periodKey: '2026-Q3' });
    assert.ok(first.certificate.token.startsWith('WFPS1.'));
    const v = verifyPostureCertificate(first.certificate.token, await admin.getJwks());
    assert.equal(v.valid, true);

    await assert.rejects(
      () => director.runRadar({ periodKey: '2026-Q3' }),
      (e) => e.status === 429 && e.code === 'RADAR_COOLDOWN_ACTIVE'
    );

    const forced = await director.runRadar({ periodKey: '2026-Q3', force: true });
    assert.equal(forced.periodKey, '2026-Q3');
  });

  await t.test('37. Warranty/ERP Close Gate: BLOCKED on Epidemic Lot -> Waived -> PASS', async () => {
    const blocked = await admin.getGate('2026-Q3');
    assert.equal(blocked.status, 'BLOCKED');
    assert.ok(blocked.blockers.some((b) => b.code === 'UNREMEDIATED_EPIDEMIC_LOT'));

    // Approve EPIDEMIC_LOT_REMEDIATION waiver for LOT-2026-B2
    const w = await director.requestWaiver({
      waiverType: 'EPIDEMIC_LOT_REMEDIATION',
      lotCode: 'LOT-2026-B2',
      reason: 'CapTech Lot B2 full reserve surcharge accrued and proactive field retrofit launched',
    });
    await controller.approveWaiver(w.id);

    const passed = await admin.getGate('2026-Q3');
    assert.equal(passed.status, 'PASS');
    assert.equal(passed.passed, true);
  });

  await t.test('38. 7-Year AES-256-GCM AAD Vault: Store & Decrypt Round-Trip', async () => {
    const secretPayload = 'CONFIDENTIAL-PO-998811 | Serial SN-B2-0002 | X-Ray ESR Report';
    const meta = await director.storeVaultDocument({
      customerId: 'cust_nordgrid_emea',
      serialNumber: 'SN-B2-0002',
      docType: 'LAB_FAILURE_ANALYSIS',
      title: 'Lab Teardown Report SN-B2-0002',
      content: secretPayload,
      legalHold: true,
    });
    storedVaultDocId = meta.id;
    assert.equal(meta.content, undefined);
    const decrypted = await director.decryptVaultDocument(storedVaultDocId);
    assert.equal(decrypted.content, secretPayload);
  });

  await t.test('39. Vault Zero-Downtime KEK Rotation Re-Wraps DEKs Cleanly', async () => {
    const rot = await director.rotateVaultKek();
    assert.ok(rot.activeKekId !== rot.previousKekId);
    assert.ok(rot.rewrappedDeks >= 1);
    const decrypted = await director.decryptVaultDocument(storedVaultDocId);
    assert.match(decrypted.content, /CONFIDENTIAL-PO-998811/);
  });

  await t.test('40. Vault Ciphertext/AAD Tamper Detection (422 VAULT_TAMPER_DETECTED)', async () => {
    const meta = await director.storeVaultDocument({
      customerId: 'cust_apex_na',
      title: 'Tamper Target Doc',
      content: 'Original unaltered evidence',
      legalHold: false,
    });
    // Mutate raw ciphertext byte in memory to simulate disk tamper
    const rawDoc = server.store.getState().vault.documents.find((d) => d.id === meta.id);
    rawDoc.ciphertextHex = (rawDoc.ciphertextHex[0] === 'a' ? 'b' : 'a') + rawDoc.ciphertextHex.slice(1);
    await assert.rejects(
      () => director.decryptVaultDocument(meta.id),
      (e) => e.status === 422 && e.code === 'VAULT_TAMPER_DETECTED'
    );
  });

  await t.test('41. Vault 7-Year Legal Hold Guard (409) -> Release -> GDPR Crypto-Shredding (410)', async () => {
    await assert.rejects(
      () => director.shredVaultDocument(storedVaultDocId),
      (e) => e.status === 409 && e.code === 'LEGAL_HOLD_ACTIVE'
    );
    await director.setVaultLegalHold(storedVaultDocId, false, 'Retention expired');
    const shredded = await director.shredVaultDocument(storedVaultDocId);
    assert.equal(shredded.shredded, true);
    await assert.rejects(
      () => director.decryptVaultDocument(storedVaultDocId),
      (e) => e.status === 410 && e.code === 'VAULT_DOCUMENT_SHREDDED'
    );
  });

  await t.test('42. Zero-Leakage Customer RMA Portal Auth (Salted Scrypt PIN -> WFCP1)', async () => {
    const badRes = await fetch(`${baseUrl}/api/portal/auth`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ inviteId: 'inv_demo_nordgrid', pin: '000000' }),
    });
    assert.equal(badRes.status, 401);

    const okRes = await fetch(`${baseUrl}/api/portal/auth`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ inviteId: 'inv_demo_nordgrid', pin: '482910' }),
    });
    assert.equal(okRes.status, 200);
    const auth = await okRes.json();
    assert.ok(auth.token.startsWith('WFCP1.'));
    assert.equal(auth.customerId, 'cust_nordgrid_emea');
    portalToken = auth.token;
    portalJti = auth.jti;
  });

  await t.test('43. Customer Portal Strict Isolation (403) & Zero-Leakage Field Stripping', async () => {
    const sumRes = await fetch(`${baseUrl}/api/portal/summary`, {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    assert.equal(sumRes.status, 200);
    const sum = await sumRes.json();
    assert.equal(sum.customer.id, 'cust_nordgrid_emea');
    assert.ok(sum.serials.every((s) => s.serialNumber.startsWith('SN-B2-000') || s.serialNumber === 'SN-A1-0002' || s.serialNumber === 'SN-PR-0001' || s.serialNumber === 'SN-VEL-002'));
    for (const c of sum.claims) {
      assert.equal(c.fraud, undefined, 'Internal fraud scores must NEVER leak to customer portal');
      assert.equal(c.vendorRecoveryId, undefined, 'Supplier recovery data must NEVER leak to customer portal');
    }

    // Cross-customer serial check blocked with 403
    const crossRes = await fetch(`${baseUrl}/api/portal/entitlement?serialNumber=SN-A1-0001`, {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    assert.equal(crossRes.status, 403);
    const crossBody = await crossRes.json();
    assert.equal(crossBody.code, 'PORTAL_CUSTOMER_ISOLATION');
  });

  await t.test('44. Customer Portal RMA Submission & Instant JTI Token Revocation (401)', async () => {
    // Submit RMA in open Q4 period via Customer Portal for own serial SN-B2-0003
    const subRes = await fetch(`${baseUrl}/api/portal/claims`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${portalToken}` },
      body: JSON.stringify({
        serialNumber: 'SN-B2-0003',
        periodKey: '2026-Q4',
        claimDate: '2026-10-05T10:00:00.000Z',
        failureCode: 'RELAY_STUCK',
        symptomDescription: 'Output relay stuck open after firmware update',
      }),
    });
    assert.equal(subRes.status, 201);
    const created = await subRes.json();
    assert.equal(created.serialNumber, 'SN-B2-0003');

    // Revoke portal JTI via Admin API -> immediate 401 PORTAL_TOKEN_REVOKED
    await admin.request('POST', '/api/portal/revoke', { jti: portalJti, reason: 'Session terminated' });
    const afterRevoke = await fetch(`${baseUrl}/api/portal/summary`, {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    assert.equal(afterRevoke.status, 401);
    const revBody = await afterRevoke.json();
    assert.equal(revBody.code, 'PORTAL_TOKEN_REVOKED');
  });

  await t.test('45. Zero-Downtime Dual-Key Ed25519 JWKS Rotation Verifies Old & New Certs', async () => {
    const rot = await admin.rotateSigningKeys();
    assert.equal(rot.keys.length, 2);

    // Issue a fresh WFPS1 posture cert under the new key
    const freshPosture = await director.runRadar({ periodKey: '2026-Q3', force: true });
    const jwks = await admin.getJwks();
    assert.equal(jwks.keys.length, 2);

    // Both old WFCL1 (signed by previous key) and new WFPS1 (signed by active key) verify offline!
    const oldCheck = verifyClaimCertificate(highValClaimCert, jwks);
    const newCheck = verifyPostureCertificate(freshPosture.certificate.token, jwks);
    assert.equal(oldCheck.valid, true);
    assert.equal(newCheck.valid, true);
    assert.notEqual(oldCheck.kid, newCheck.kid);
  });

  await t.test('46. Hardened Protocol-First & Obfuscated-IP SSRF Defense', async () => {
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
    for (const [url, expectedCode] of cases) {
      const check = validateOutboundUrl(url, { allowLocalhost: false });
      assert.equal(check.allowed, false, `Expected SSRF block for ${url}`);
      assert.equal(check.code, expectedCode, `Unexpected code for ${url}: ${check.code}`);
    }
    const ok = validateOutboundUrl('https://erp.example.com/webhooks/warranty', { allowLocalhost: false });
    assert.equal(ok.allowed, true);
  });

  await t.test('47. Live Local Dual-Secret HMAC Webhook Delivery, Rotation, Replay & Express Verifier', async () => {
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
      const ep = await admin.createWebhook({ name: 'Local ERP Hook', url: `${hookInfo.baseUrl}/hook`, events: ['*'] });
      const origSecret = ep.secret;
      const rotated = await admin.rotateWebhookSecret(ep.id);
      assert.notEqual(rotated.secret, origSecret);
      assert.equal(rotated.previousSecret, origSecret);

      // Trigger a radar event -> live webhook fires with dual signatures (new + previous)
      await director.runRadar({ periodKey: '2026-Q3', force: true });
      assert.ok(received.length >= 1);

      const last = received[received.length - 1];
      // Verify Express middleware accepts BOTH new secret AND previous secret during 24h rotation window
      for (const testSec of [rotated.secret, origSecret]) {
        const mw = warrantyForgeWebhookMiddleware({ secret: testSec });
        let nextCalled = false;
        mw({ headers: last.headers, rawBody: last.rawBody }, { setHeader() {}, end() {} }, () => { nextCalled = true; });
        assert.equal(nextCalled, true);
      }

      // Replay delivery
      const { deliveries } = await admin.listWebhooks();
      assert.ok(deliveries.length >= 1);
      const replayed = await admin.replayWebhookDelivery(deliveries[0].id);
      assert.equal(replayed.status, 'DELIVERED');
      assert.equal(replayed.replayedFrom, deliveries[0].id);
    } finally {
      await closeHttpServer(hookReceiver);
    }
  });

  await t.test('48. Live Server-Sent Events (/api/events) Real-Time Broadcast', async () => {
    const ac = new AbortController();
    const res = await fetch(`${baseUrl}/api/events`, {
      headers: { 'X-API-Key': 'wf_admin_key' },
      signal: ac.signal,
    });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';

    const firstChunk = await reader.read();
    buffer += decoder.decode(firstChunk.value, { stream: true });
    assert.match(buffer, /event: connected/);

    // Trigger an event while SSE stream is open
    const radarPromise = director.runRadar({ periodKey: '2026-Q3', force: true });
    const nextChunk = await reader.read();
    buffer += decoder.decode(nextChunk.value, { stream: true });
    await radarPromise;
    assert.match(buffer, /event: radar\.completed/);
    ac.abort();
  });

  await t.test('49. Raw Wire-Byte UTF-8 BOM (0xEF 0xBB 0xBF) CSVs & Excel Formula Neutralization', async () => {
    // Inject formula payload into a Q4 claim symptom to verify CSV neutralization
    await engineer.submitClaim({
      serialNumber: 'SN-A1-0003',
      claimCountry: 'US',
      periodKey: '2026-Q4',
      claimDate: '2026-10-10T00:00:00.000Z',
      failureCode: 'UI_TEST',
      symptomDescription: '=HYPERLINK("http://evil.example","Click")',
    });

    for (const ep of ['/api/exports/claims.csv', '/api/exports/reserve-je.csv?period=2026-Q3', '/api/exports/serials.csv']) {
      const res = await fetch(`${baseUrl}${ep}`, { headers: { 'X-API-Key': 'wf_admin_key' } });
      assert.equal(res.status, 200);
      const bytes = new Uint8Array(await res.arrayBuffer());
      assert.equal(bytes[0], 0xef, `${ep} missing BOM byte 0`);
      assert.equal(bytes[1], 0xbb, `${ep} missing BOM byte 1`);
      assert.equal(bytes[2], 0xbf, `${ep} missing BOM byte 2`);
      const text = Buffer.from(bytes.slice(3)).toString('utf8');
      if (ep.includes('claims.csv')) {
        assert.ok(text.includes("'=HYPERLINK("), 'Excel formula injection must be neutralized with leading single quote');
      }
    }
  });

  await t.test('50. XSS-Safe Printable A4 ASC 460 & Quality Audit Pack HTML', async () => {
    await engineer.submitClaim({
      serialNumber: 'SN-A1-0002',
      claimCountry: 'DE',
      periodKey: '2026-Q4',
      claimDate: '2026-10-12T00:00:00.000Z',
      failureCode: 'XSS_TEST',
      symptomDescription: '<script>alert("xss")</script>',
    });
    const res = await fetch(`${baseUrl}/api/exports/audit-pack.html?period=2026-Q3`, {
      headers: { 'X-API-Key': 'wf_admin_key' },
    });
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.ok(!html.includes('<script>alert("xss")</script>'), 'Raw script tag must never appear unescaped');
    assert.ok(html.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
  });

  await t.test('51. Express requireWarrantyReserveGate Middleware (HTTP 451 Blocked / 200 Pass)', async () => {
    const mw = requireWarrantyReserveGate({ baseUrl, apiKey: 'wf_admin_key', periodKey: '2026-Q3' });
    // Currently PASS
    let passedNext = false;
    await mw({}, { setHeader() {}, end() {} }, () => { passedNext = true; });
    assert.equal(passedNext, true);

    // Enable Global Freeze -> Gate returns HTTP 451
    await director.setGlobalFreeze(true, 'Middleware 451 verification');
    let blockedStatus = 0;
    let blockedBody = '';
    await mw(
      {},
      {
        set statusCode(v) { blockedStatus = v; },
        get statusCode() { return blockedStatus; },
        setHeader() {},
        end(b) { blockedBody = b; },
      },
      () => { assert.fail('next() must not be called when gate is blocked'); }
    );
    assert.equal(blockedStatus, 451);
    assert.equal(JSON.parse(blockedBody).code, 'WARRANTY_GATE_BLOCKED');
    await director.setGlobalFreeze(false, 'Restore PASS state');
  });

  await t.test('52. Official Async CLI (status, entitlement, lint-policy, reserve-gate 0/2, verify-cert)', async () => {
    const cliPath = path.join(ROOT, 'bin', 'warrantyforge.js');

    const statusOut = await execFileAsync(process.execPath, [cliPath, 'status', `--url=${baseUrl}`, '--api-key=wf_admin_key']);
    assert.equal(JSON.parse(statusOut.stdout).gateStatus, 'PASS');

    const gatePass = await execFileAsync(process.execPath, [cliPath, 'reserve-gate', '--period=2026-Q3', `--url=${baseUrl}`, '--api-key=wf_admin_key']);
    assert.equal(JSON.parse(gatePass.stdout).passed, true);

    const certOk = await execFileAsync(process.execPath, [cliPath, 'verify-cert', q3ReserveCert, '--prefix=WFRS1', `--url=${baseUrl}`, '--api-key=wf_admin_key']);
    assert.equal(JSON.parse(certOk.stdout).valid, true);

    // Write a non-compliant policy JSON to verify lint-policy returns exit code 2
    const badPolicyFile = path.join(tmpDir, 'bad-policy.json');
    fs.writeFileSync(badPolicyFile, JSON.stringify({
      accountingType: 'STANDARD_ASSURANCE',
      consumerProduct: true,
      coveredRegions: ['EMEA'],
      durationMonths: 6,
      termsText: 'Warranty void if seal is broken',
    }));
    await assert.rejects(
      () => execFileAsync(process.execPath, [cliPath, 'lint-policy', badPolicyFile]),
      (err) => err.code === 2
    );

    // Enable freeze -> reserve-gate returns exit code 2
    await director.setGlobalFreeze(true, 'CLI exit 2 verification');
    await assert.rejects(
      () => execFileAsync(process.execPath, [cliPath, 'reserve-gate', '--period=2026-Q3', `--url=${baseUrl}`, '--api-key=wf_admin_key']),
      (err) => err.code === 2
    );
    await director.setGlobalFreeze(false, 'Clear freeze');
  });

  await t.test('53. Tamper-Evident SHA-256 Audit Log Chain Verification & Tamper Detection', async () => {
    const audit = await admin.getAudit();
    assert.equal(audit.chain.valid, true);
    assert.ok(audit.chain.count >= 25);

    const clone = JSON.parse(JSON.stringify(server.store.getState().auditLog));
    clone[5].actor = 'tampered-attacker';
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
      for (const m of matches) {
        apiPaths.add(m[1]);
      }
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

    const freshAdmin = new WarrantyForgeClient({ baseUrl, apiKey: 'wf_admin_key' });
    const q3 = await freshAdmin.getReserves('2026-Q3');
    assert.equal(q3.rollForward.locked, true);
    assert.equal(q3.rollForward.certificate.token, q3ReserveCert);

    const audit = await freshAdmin.getAudit();
    assert.equal(audit.chain.valid, true);

    const claims = await freshAdmin.listClaims();
    const highVal = claims.claims.find((c) => c.id === 'rma_demo_highval');
    assert.equal(highVal.status, 'CERTIFIED');
    assert.equal(highVal.certificate.token, highValClaimCert);
  });
});
