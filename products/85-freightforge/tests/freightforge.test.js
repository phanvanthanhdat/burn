'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');

const { createAppServer } = require('../src/server');
const { verifyAuditChain, validateOutboundUrl } = require('../src/security');
const {
  FreightForgeClient,
  verifyAuditCertificate,
  verifyClaimCertificate,
  verifySettlementCertificate,
  verifyWaiverCertificate,
  verifyRadarCertificate,
  verifyWebhookSignature,
  freightForgeWebhookMiddleware,
  requireFreightAuditCleared,
} = require('../sdk/index');

const PRODUCT_ROOT = path.join(__dirname, '..');
const CLI_PATH = path.join(PRODUCT_ROOT, 'bin', 'freightforge.js');

function listenServer(server) {
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve(`http://127.0.0.1:${addr.port}`);
    });
  });
}

function closeServer(server) {
  return new Promise((resolve) => server.close(() => resolve()));
}

async function reqJson(baseUrl, method, endpoint, { key = 'ff_admin_key', token = null, body = undefined } = {}) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  else if (key) headers['X-API-Key'] = key;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${endpoint}`, {
    method,
    headers,
    body: body !== undefined ? (typeof body === 'string' ? body : JSON.stringify(body)) : undefined,
  });
  const rawBuf = Buffer.from(await res.arrayBuffer());
  const text = rawBuf.toString('utf8');
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    // non-json response
  }
  return { status: res.status, headers: res.headers, json, text, rawBuf };
}

function runCli(args, env = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [CLI_PATH, ...args], {
      env: { ...process.env, ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (c) => {
      stdout += c.toString('utf8');
    });
    child.stderr.on('data', (c) => {
      stderr += c.toString('utf8');
    });
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

test('FreightForge 60-Point Commercial Verification Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'freightforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');

  let server = createAppServer({ dataFile, allowLocalhostWebhooks: true });
  let baseUrl = await listenServer(server);

  const receivedHooks = [];
  let hookShouldFail = false;
  const hookServer = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      receivedHooks.push({
        headers: req.headers,
        rawBody,
        json: JSON.parse(rawBody),
      });
      res.writeHead(hookShouldFail ? 500 : 200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: !hookShouldFail }));
    });
  });
  const hookUrl = await listenServer(hookServer);

  t.after(async () => {
    await closeServer(server);
    await closeServer(hookServer);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // Shared fixtures across subtests
  let jwksInitial;
  let auditCertToken;
  let claimCertToken;
  let settlementCertToken;
  let waiverCertToken;
  let radarCertToken;
  let customRateCardId;
  let customShipmentId;
  let customNoPodInvoiceId;
  let waiverId;
  let settlementId;
  let vaultDocId;
  let webhookId;
  let webhookOldSecret;
  let webhookNewSecret;
  let portalToken;
  let portalJti;

  await t.test('01. Health, JWKS Ed25519 key structure & strict security headers', async () => {
    const h = await reqJson(baseUrl, 'GET', '/api/health', { key: null });
    assert.equal(h.status, 200);
    assert.equal(h.json.ok, true);
    assert.equal(h.json.product, 'FreightForge');
    assert.equal(h.json.auditChainValid, true);
    assert.match(h.headers.get('content-security-policy'), /script-src 'self'/);
    assert.equal(h.headers.get('x-frame-options'), 'DENY');
    assert.equal(h.headers.get('x-content-type-options'), 'nosniff');

    const j = await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { key: null });
    assert.equal(j.status, 200);
    assert.equal(j.json.keys.length, 1);
    assert.equal(j.json.keys[0].crv, 'Ed25519');
    jwksInitial = j.json;
  });

  await t.test('02. Seeded Overview KPIs & Statutory Frameworks directory', async () => {
    const ov = await reqJson(baseUrl, 'GET', '/api/overview');
    assert.equal(ov.status, 200);
    assert.equal(ov.json.kpis.carrierRateCards, 4);
    assert.equal(ov.json.kpis.shipmentsTracked, 5);
    assert.equal(ov.json.kpis.invoicesAudited, 4);
    assert.equal(ov.json.kpis.osraBlockedCount, 1);
    assert.ok(ov.json.kpis.totalOverchargeCents > 0);

    const st = await reqJson(baseUrl, 'GET', '/api/statutes');
    assert.equal(st.status, 200);
    assert.equal(st.json.frameworks.length, 4);
    assert.equal(st.json.nmfcDensityTable.length, 18);
  });

  await t.test('03. Exact BigInt Parcel DIM Weight calculation (contract 166 vs retail 139)', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/tariffs/calc-dim-nmfc', {
      body: { lengthIn: 24, widthIn: 18, heightIn: 16, actualWeightLbs: 14, contractDimDivisor: 166, billedDimDivisor: 139 },
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.cubicInches, 6912);
    assert.equal(r.json.contractDimWeightLbs, 42);
    assert.equal(r.json.billedDimWeightLbs, 50);
    assert.equal(r.json.excessDimWeightLbs, 8);
  });

  await t.test('04. Exact NMFC 18-tier density-to-class calculation (12.75 PCF -> Class 85)', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/tariffs/calc-dim-nmfc', {
      body: { lengthIn: 48, widthIn: 40, heightIn: 60, actualWeightLbs: 850, contractDimDivisor: 194, billedDimDivisor: 194 },
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.densityPcf, 12.75);
    assert.equal(r.json.nmfcClass, 85);
  });

  await t.test('05. Negative and non-integer inputs rejected with 400', async () => {
    const neg = await reqJson(baseUrl, 'POST', '/api/tariffs/calc-dim-nmfc', {
      body: { lengthIn: -10, widthIn: 10, heightIn: 10, actualWeightLbs: 10 },
    });
    assert.equal(neg.status, 400);
    assert.equal(neg.json.error, 'NEGATIVE_INTEGER_FORBIDDEN');

    const flt = await reqJson(baseUrl, 'POST', '/api/tariffs/calc-dim-nmfc', {
      body: { lengthIn: 10.5, widthIn: 10, heightIn: 10, actualWeightLbs: 10 },
    });
    assert.equal(flt.status, 400);
    assert.equal(flt.json.error, 'INVALID_INTEGER_VALUE');
  });

  await t.test('06. Seeded UPS Parcel invoice audit detects DIM 139 breach, FSC overcharge & 100% GSR late refund', async () => {
    const list = await reqJson(baseUrl, 'GET', '/api/invoices');
    const ups = list.json.invoices.find((i) => i.id === 'finv_ups_dim_gsr');
    assert.ok(ups);
    assert.equal(ups.status, 'DISPUTED_SHORT_PAY');
    assert.equal(ups.varianceBreakdown.dimWeightVarianceCents, 1480); // 8 lbs * 185c
    assert.equal(ups.varianceBreakdown.gsrLateRefundCents, 7770); // 42 lbs * 185c
    assert.equal(ups.varianceBreakdown.fscVarianceCents, 568); // 1850 - round(7770*0.165)=1282
    assert.equal(ups.overchargeCents, 9818);
  });

  await t.test('07. Seeded ODFL LTL invoice audit detects unauthorized NMFC Class 85->150 reclass & unapproved Liftgate', async () => {
    const list = await reqJson(baseUrl, 'GET', '/api/invoices');
    const odfl = list.json.invoices.find((i) => i.id === 'finv_odfl_reclass');
    assert.ok(odfl);
    assert.equal(odfl.status, 'DISPUTED_SHORT_PAY');
    assert.equal(odfl.varianceBreakdown.nmfcReclassVarianceCents, 25840);
    assert.equal(odfl.varianceBreakdown.accessorialVarianceCents, 14500);
    assert.ok(odfl.overchargeCents > 40000);
  });

  await t.test('08. Seeded XPO FTL clean invoice passes with $0 overcharge', async () => {
    const list = await reqJson(baseUrl, 'GET', '/api/invoices');
    const xpo = list.json.invoices.find((i) => i.id === 'finv_xpo_clean');
    assert.ok(xpo);
    assert.equal(xpo.status, 'APPROVED_CLEAN');
    assert.equal(xpo.overchargeCents, 0);
  });

  await t.test('09. Seeded Maersk Ocean D&D invoice billed 38 days late triggers BLOCKED_OSRA_INVALID', async () => {
    const list = await reqJson(baseUrl, 'GET', '/api/invoices');
    const maeu = list.json.invoices.find((i) => i.id === 'finv_maeu_osra_violation');
    assert.ok(maeu);
    assert.equal(maeu.status, 'BLOCKED_OSRA_INVALID');
    assert.equal(maeu.osraAudit.violated30DayRule, true);
    assert.equal(maeu.osraAudit.daysAfterReturnToBill, 38);
    assert.equal(maeu.expectedDetentionDemurrageCents, 0);
    assert.equal(maeu.varianceBreakdown.detentionDemurrageVarianceCents, 90000);
  });

  await t.test('10. OSRA 2022 compliant Ocean D&D check excludes carrier/port fault days', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/tariffs/osra-check', {
      body: {
        lastFreeDayDate: '2026-11-01',
        containerReturnedDate: '2026-11-06', // 5 overdue days
        invoiceIssuedDate: '2026-11-20', // 14 days after return (compliant <= 30)
        carrierOrPortFaultDays: 2, // 3 net billable days
        dailyRateCents: 22500,
      },
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.osraCompliant, true);
    assert.equal(r.json.netBillableDays, 3);
    assert.equal(r.json.expectedDemurrageCents, 67500);
  });

  await t.test('11. OSRA 2022 missing statutory elements renders invoice uncollectible ($0 due)', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/tariffs/osra-check', {
      body: {
        lastFreeDayDate: '2026-11-01',
        containerReturnedDate: '2026-11-05',
        invoiceIssuedDate: '2026-11-10',
        hasContainerNumber: false,
        hasPortTerminal: false,
        hasDailyRateBreakdown: true,
        dailyRateCents: 22500,
      },
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.osraCompliant, false);
    assert.deepEqual(r.json.missingElements, ['CONTAINER_NUMBER', 'PORT_TERMINAL_NAME']);
    assert.equal(r.json.expectedDemurrageCents, 0);
  });

  await t.test('12. FTL Detention calculator bills exact quarter-hour ceiling after 120m free time', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/tariffs/detention-calc', {
      body: {
        gateInAt: '2026-11-25T08:00:00Z',
        gateOutAt: '2026-11-25T10:35:00Z', // 155 min -> 35 min billable -> 3 quarter-hrs -> $56.25
        freeTimeMinutes: 120,
        detentionRatePerHourCents: 7500,
      },
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.billableMinutes, 35);
    assert.equal(r.json.billableQuarterHours, 3);
    assert.equal(r.json.expectedDetentionCents, 5625);
  });

  await t.test('13. FTL Detention calculator waives fee on carrier late arrival', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/tariffs/detention-calc', {
      body: {
        gateInAt: '2026-11-25T08:00:00Z',
        gateOutAt: '2026-11-25T13:00:00Z',
        freeTimeMinutes: 120,
        detentionRatePerHourCents: 7500,
        carrierLateArrival: true,
      },
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.expectedDetentionCents, 0);
    assert.equal(r.json.waivedReason, 'CARRIER_MISSED_APPOINTMENT_FORFEITS_DETENTION');
  });

  await t.test('14. Carrier Invoice Compliance Linter flags multi-violation payload', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/tariffs/lint-invoice', {
      body: {
        mode: 'OCEAN_DRAYAGE',
        lastFreeDayDate: '2026-10-01',
        containerReturnedDate: '2026-10-05',
        invoiceIssuedDate: '2026-11-15', // 41 days late
        billedFscBps: 3100,
        contractFscBps: 2400,
        unapprovedAccessorialCount: 2,
        podMissing: true,
      },
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.passed, false);
    assert.equal(r.json.findingCount, 4);
  });

  await t.test('15. Duplicate PRO/BOL/Tracking guard rejects double-billing with 409', async () => {
    const dup = await reqJson(baseUrl, 'POST', '/api/invoices/audit', {
      body: {
        shipmentId: 'shp_ltl_odfl_01',
        invoiceNumber: 'INV-ODFL-2026-8841-DUP',
        invoiceIssuedDate: '2026-11-25',
        billedLinehaulCents: 45220,
        billedFscCents: 12888,
      },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.error, 'DUPLICATE_FREIGHT_INVOICE');
  });

  await t.test('16. Create custom FedEx Ground rate card & shipment (with pre-approved Liftgate)', async () => {
    const rc = await reqJson(baseUrl, 'POST', '/api/rate-cards', {
      body: {
        scac: 'FDEG',
        carrierName: 'FedEx Freight & Ground',
        mode: 'LTL',
        regionCode: 'US_WEST',
        ratePerLbCents: 40,
        contractFscBps: 2500,
        accessorialCapsCents: { LIFTGATE: 8500 },
        dualControlThresholdCents: 100000,
      },
    });
    assert.equal(rc.status, 201);
    customRateCardId = rc.json.rateCard.id;

    const shp = await reqJson(baseUrl, 'POST', '/api/shipments', {
      body: {
        rateCardId: customRateCardId,
        regionCode: 'US_WEST',
        bolNumber: 'BOL-FDEG-7001',
        proNumber: 'PRO-FDEG-7001',
        actualWeightLbs: 1000,
        dimensionsIn: { length: 48, width: 40, height: 48 },
        contractedLinehaulCents: 60000,
        approvedAccessorials: ['LIFTGATE'],
        podSigned: true,
      },
    });
    assert.equal(shp.status, 201);
    customShipmentId = shp.json.shipment.id;
  });

  await t.test('17. Accessorial contract cap catches over-cap Liftgate ($120 billed vs $85 cap)', async () => {
    const inv = await reqJson(baseUrl, 'POST', '/api/invoices/audit', {
      key: 'ff_ops_key',
      body: {
        shipmentId: customShipmentId,
        invoiceNumber: 'INV-FDEG-7001',
        invoiceIssuedDate: '2026-12-02',
        billedLinehaulCents: 60000,
        billedFscCents: 15000, // Exact 25%
        billedAccessorials: [{ code: 'LIFTGATE', billedCents: 12000 }], // $35 over $85 cap
      },
    });
    assert.equal(inv.status, 201);
    assert.equal(inv.json.invoice.varianceBreakdown.accessorialVarianceCents, 3500);
    assert.equal(inv.json.invoice.auditedPayableCents, 83500);
    assert.equal(inv.json.invoice.accessorialAuditLines[0].status, 'DISPUTED_OVER_CAP');
  });

  await t.test('18. Double-Entry GL Freight Allocation JEs balance to the exact cent', async () => {
    const jes = await reqJson(baseUrl, 'GET', '/api/journal-entries');
    assert.equal(jes.status, 200);
    assert.ok(jes.json.journalEntries.length >= 5);
    for (const je of jes.json.journalEntries) {
      assert.equal(je.balanced, true);
      assert.equal(je.totalDebitsCents, je.totalCreditsCents);
      const sumDr = je.lines.reduce((a, l) => a + l.debitCents, 0);
      const sumCr = je.lines.reduce((a, l) => a + l.creditCents, 0);
      assert.equal(sumDr, je.totalDebitsCents);
      assert.equal(sumCr, je.totalCreditsCents);
    }
  });

  await t.test('19. Strict SoD blocks invoice auditor from self-certifying high-variance invoice', async () => {
    // Seeded finv_odfl_reclass was audited by usr_ops (overcharge > $500 -> requiresDualControl)
    // Add an invoice audited by ff_audit_mgr_key so we test direct self-cert block with certify permission
    const shp2 = await reqJson(baseUrl, 'POST', '/api/shipments', {
      key: 'ff_audit_mgr_key',
      body: {
        rateCardId: customRateCardId,
        regionCode: 'US_WEST',
        bolNumber: 'BOL-FDEG-7002',
        proNumber: 'PRO-FDEG-7002',
        actualWeightLbs: 1500,
        contractedLinehaulCents: 120000,
        podSigned: true,
      },
    });
    const inv2 = await reqJson(baseUrl, 'POST', '/api/invoices/audit', {
      key: 'ff_audit_mgr_key',
      body: {
        shipmentId: shp2.json.shipment.id,
        invoiceNumber: 'INV-FDEG-7002-HV',
        invoiceIssuedDate: '2026-12-03',
        billedLinehaulCents: 120000,
        billedFscCents: 30000,
      },
    });
    assert.equal(inv2.status, 201);
    assert.equal(inv2.json.invoice.status, 'PENDING_DUAL_APPROVAL');

    const selfCert = await reqJson(baseUrl, 'POST', `/api/invoices/${inv2.json.invoice.id}/certify`, {
      key: 'ff_audit_mgr_key',
      body: {},
    });
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.json.error, 'SELF_APPROVAL_FORBIDDEN');
  });

  await t.test('20. Independent CFO certifies invoice & issues offline-verifiable Ed25519 FFAU1 certificate', async () => {
    const cert = await reqJson(baseUrl, 'POST', '/api/invoices/finv_odfl_reclass/certify', {
      key: 'ff_cfo_key',
      body: {},
    });
    assert.equal(cert.status, 200);
    assert.equal(cert.json.invoice.certified, true);
    auditCertToken = cert.json.certificate.token;
    const verified = verifyAuditCertificate(auditCertToken, jwksInitial);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.invoiceId, 'finv_odfl_reclass');
  });

  await t.test('21. Certifying OSRA-invalid Ocean D&D invoice blocked with 409 OSRA_INVOICE_UNCOLLECTIBLE', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/invoices/finv_maeu_osra_violation/certify', {
      key: 'ff_cfo_key',
      body: {},
    });
    assert.equal(res.status, 409);
    assert.equal(res.json.error, 'OSRA_INVOICE_UNCOLLECTIBLE');
  });

  await t.test('22. Carmack 9-month claim enforces released-value liability cap ($15,000 on $18,500 claim)', async () => {
    const list = await reqJson(baseUrl, 'GET', '/api/claims');
    const cmk = list.json.claims.find((c) => c.id === 'clm_demo_carmack_odfl');
    assert.ok(cmk);
    assert.equal(cmk.claimedAmountCents, 1850000);
    assert.equal(cmk.carrierLiabilityCapCents, 1500000);
    assert.equal(cmk.recoverableCapCents, 1500000);
    assert.match(cmk.citation, /49 U\.S\.C\. § 14706/);
  });

  await t.test('23. Expired 15-day Parcel GSR claim marked TIME_BARRED & blocked on submit with 409', async () => {
    const expired = await reqJson(baseUrl, 'POST', '/api/claims', {
      key: 'ff_ops_key',
      body: {
        claimType: 'PARCEL_GSR_LATE',
        invoiceId: 'finv_ups_dim_gsr',
        triggerDate: '2026-10-01', // >15 days before 2026-12-06
        asOfDate: '2026-12-06',
        claimedAmountCents: 7770,
        reason: 'Expired GSR late delivery test',
      },
    });
    assert.equal(expired.status, 201);
    assert.equal(expired.json.claim.status, 'TIME_BARRED');

    const sub = await reqJson(baseUrl, 'POST', `/api/claims/${expired.json.claim.id}/submit`, {
      key: 'ff_audit_mgr_key',
      body: { asOfDate: '2026-12-06' },
    });
    assert.equal(sub.status, 409);
    assert.equal(sub.json.error, 'CLAIM_WINDOW_EXPIRED');
  });

  await t.test('24. Valid GSR claim submission issues Ed25519 FFCL1 certificate with evidence digest', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/claims/clm_demo_gsr_ups/submit', {
      key: 'ff_audit_mgr_key',
      body: { asOfDate: '2026-12-06' },
    });
    assert.equal(sub.status, 200);
    assert.equal(sub.json.claim.status, 'SUBMITTED');
    claimCertToken = sub.json.certificate.token;
    const verified = verifyClaimCertificate(claimCertToken, jwksInitial);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.claimId, 'clm_demo_gsr_ups');
    assert.ok(verified.payload.evidenceDigest);
  });

  await t.test('25. Strict SoD blocks claim submitter from self-settling >= $500 Carmack claim', async () => {
    const sub = await reqJson(baseUrl, 'POST', '/api/claims/clm_demo_carmack_odfl/submit', {
      key: 'ff_audit_mgr_key',
      body: { asOfDate: '2026-12-06' },
    });
    assert.equal(sub.status, 200);

    const selfSettle = await reqJson(baseUrl, 'POST', '/api/claims/clm_demo_carmack_odfl/resolve', {
      key: 'ff_audit_mgr_key',
      body: { outcome: 'SETTLED', recoveredAmountCents: 1500000, carrierCreditMemoRef: 'CM-SELF-1' },
    });
    assert.equal(selfSettle.status, 409);
    assert.equal(selfSettle.json.error, 'SELF_APPROVAL_FORBIDDEN');
  });

  await t.test('26. Independent CFO settles Carmack claim & posts balanced recovery GL JE', async () => {
    const res = await reqJson(baseUrl, 'POST', '/api/claims/clm_demo_carmack_odfl/resolve', {
      key: 'ff_cfo_key',
      body: { outcome: 'SETTLED', recoveredAmountCents: 1500000, carrierCreditMemoRef: 'CM-ODFL-2026-991' },
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.claim.status, 'SETTLED');
    assert.equal(res.json.claim.recoveredAmountCents, 1500000);
    assert.equal(res.json.journalEntry.balanced, true);
    assert.equal(res.json.journalEntry.totalDebitsCents, 1500000);
  });

  await t.test('27. Missing-POD shipment blocks ERP AP Release Gate (MISSING_SIGNED_POD)', async () => {
    const shpNoPod = await reqJson(baseUrl, 'POST', '/api/shipments', {
      key: 'ff_ops_key',
      body: {
        rateCardId: customRateCardId,
        regionCode: 'US_WEST',
        bolNumber: 'BOL-FDEG-NOPOD',
        proNumber: 'PRO-FDEG-NOPOD',
        actualWeightLbs: 400,
        contractedLinehaulCents: 30000,
        podSigned: false,
      },
    });
    const invNoPod = await reqJson(baseUrl, 'POST', '/api/invoices/audit', {
      key: 'ff_ops_key',
      body: {
        shipmentId: shpNoPod.json.shipment.id,
        invoiceNumber: 'INV-FDEG-NOPOD',
        invoiceIssuedDate: '2026-12-04',
        billedLinehaulCents: 30000,
        billedFscCents: 7500,
      },
    });
    assert.equal(invNoPod.status, 201);
    customNoPodInvoiceId = invNoPod.json.invoice.id;

    const gate = await reqJson(baseUrl, 'GET', `/api/gate/ap-release?invoiceId=${customNoPodInvoiceId}`);
    assert.equal(gate.status, 200);
    assert.equal(gate.json.decision, 'BLOCKED');
    assert.ok(gate.json.blockers.some((b) => b.code === 'MISSING_SIGNED_POD'));
  });

  await t.test('28. Governance Waiver enforces Strict SoD (requester cannot self-approve)', async () => {
    const reqW = await reqJson(baseUrl, 'POST', '/api/exceptions', {
      key: 'ff_audit_mgr_key',
      body: {
        invoiceId: customNoPodInvoiceId,
        waiverType: 'MISSING_POD_PAYMENT_RELEASE',
        justification: 'Customer confirmed dock receipt via email; carrier POD scanner offline.',
      },
    });
    assert.equal(reqW.status, 201);
    waiverId = reqW.json.waiver.id;

    const selfApp = await reqJson(baseUrl, 'POST', `/api/exceptions/${waiverId}/approve`, {
      key: 'ff_audit_mgr_key',
      body: {},
    });
    assert.equal(selfApp.status, 409);
    assert.equal(selfApp.json.error, 'SELF_APPROVAL_FORBIDDEN');
  });

  await t.test('29. Independent CFO approves FFWA1 waiver -> AP Release Gate flips to PASS', async () => {
    const app = await reqJson(baseUrl, 'POST', `/api/exceptions/${waiverId}/approve`, {
      key: 'ff_cfo_key',
      body: {},
    });
    assert.equal(app.status, 200);
    waiverCertToken = app.json.certificate.token;
    assert.equal(verifyWaiverCertificate(waiverCertToken, jwksInitial).valid, true);

    const gate = await reqJson(baseUrl, 'GET', `/api/gate/ap-release?invoiceId=${customNoPodInvoiceId}`);
    assert.equal(gate.json.decision, 'PASS');
  });

  await t.test('30. Revoking FFWA1 waiver immediately flips AP Release Gate back to BLOCKED', async () => {
    const rev = await reqJson(baseUrl, 'POST', `/api/exceptions/${waiverId}/revoke`, {
      key: 'ff_cfo_key',
      body: { reason: 'Customer reported shortage' },
    });
    assert.equal(rev.status, 200);
    assert.equal(rev.json.waiver.revoked, true);

    const gate = await reqJson(baseUrl, 'GET', `/api/gate/ap-release?invoiceId=${customNoPodInvoiceId}`);
    assert.equal(gate.json.decision, 'BLOCKED');
  });

  await t.test('31. AP Settlement Batch blocks OSRA-invalid Ocean invoice with 409', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/settlements/prepare', {
      key: 'ff_ops_key',
      body: {
        batchCode: 'AP-BAD-OSRA',
        invoiceIds: ['finv_xpo_clean', 'finv_maeu_osra_violation'],
      },
    });
    assert.equal(bad.status, 409);
    assert.equal(bad.json.error, 'SETTLEMENT_GATE_BLOCKED');
  });

  await t.test('32. AP Settlement Batch succeeds for cleared invoices (XPO clean + ODFL certified)', async () => {
    const ok = await reqJson(baseUrl, 'POST', '/api/settlements/prepare', {
      key: 'ff_audit_mgr_key',
      body: {
        batchCode: 'AP-FRT-2026-W49',
        invoiceIds: ['finv_xpo_clean', 'finv_odfl_reclass'],
      },
    });
    assert.equal(ok.status, 201);
    settlementId = ok.json.settlement.id;
    assert.equal(ok.json.settlement.invoiceCount, 2);
    assert.ok(ok.json.settlement.totalShortPaySavedCents > 40000);
  });

  await t.test('33. Strict SoD blocks settlement batch preparer from self-certifying AP release', async () => {
    // Prepare with CFO and try to self-certify with CFO
    const prepCfo = await reqJson(baseUrl, 'POST', '/api/settlements/prepare', {
      key: 'ff_cfo_key',
      body: { batchCode: 'AP-SOD-TEST', invoiceIds: ['finv_xpo_clean'] },
    });
    assert.equal(prepCfo.status, 201);

    const selfCert = await reqJson(baseUrl, 'POST', `/api/settlements/${prepCfo.json.settlement.id}/certify`, {
      key: 'ff_cfo_key',
      body: {},
    });
    assert.equal(selfCert.status, 409);
    assert.equal(selfCert.json.error, 'SELF_APPROVAL_FORBIDDEN');
  });

  await t.test('34. Independent CFO certifies AP Settlement Batch & issues Ed25519 FFST1 certificate', async () => {
    const cert = await reqJson(baseUrl, 'POST', `/api/settlements/${settlementId}/certify`, {
      key: 'ff_cfo_key',
      body: {},
    });
    assert.equal(cert.status, 200);
    assert.equal(cert.json.settlement.status, 'CERTIFIED_RELEASED');
    settlementCertToken = cert.json.certificate.token;
    const v = verifySettlementCertificate(settlementCertToken, jwksInitial);
    assert.equal(v.valid, true);
    assert.equal(v.payload.batchCode, 'AP-FRT-2026-W49');
  });

  await t.test('35. Global Audit Freeze blocks certifications & settlements with 423 and blocks AP gate', async () => {
    const frz = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      key: 'ff_cfo_key',
      body: { active: true, reason: 'Q4 Freight Accrual Close' },
    });
    assert.equal(frz.status, 200);
    assert.equal(frz.json.governance.globalAuditFreeze, true);

    const blockedPrep = await reqJson(baseUrl, 'POST', '/api/settlements/prepare', {
      key: 'ff_ops_key',
      body: { batchCode: 'AP-FROZEN', invoiceIds: ['finv_xpo_clean'] },
    });
    assert.equal(blockedPrep.status, 423);
    assert.equal(blockedPrep.json.error, 'AUDIT_FREEZE_ACTIVE');

    const gate = await reqJson(baseUrl, 'GET', '/api/gate/ap-release?invoiceId=finv_xpo_clean');
    assert.equal(gate.json.decision, 'BLOCKED');
  });

  await t.test('36. Releasing Global Audit Freeze restores AP Gate PASS', async () => {
    const unfrz = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      key: 'ff_cfo_key',
      body: { active: false },
    });
    assert.equal(unfrz.status, 200);
    assert.equal(unfrz.json.governance.globalAuditFreeze, false);

    const gate = await reqJson(baseUrl, 'GET', '/api/gate/ap-release?invoiceId=finv_xpo_clean');
    assert.equal(gate.json.decision, 'PASS');
  });

  await t.test('37. Recovery Radar issues Ed25519 FFPS1 certificate with exact recovery metrics', async () => {
    const r = await reqJson(baseUrl, 'POST', '/api/radar/run', {
      key: 'ff_audit_mgr_key',
      body: { asOfDate: '2026-12-06' },
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.posture.totalRecoveredCents, 1500000);
    radarCertToken = r.json.certificate.token;
    assert.equal(verifyRadarCertificate(radarCertToken, jwksInitial).valid, true);
  });

  await t.test('38. Ed25519 JWKS Key Rotation retains previous key & signs new certs with rotated kid', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/security/rotate-jwks', { key: 'ff_cfo_key', body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.keys.length, 2);

    // Old cert still verifies against rotated JWKS
    assert.equal(verifyAuditCertificate(auditCertToken, rot.json).valid, true);

    // New radar cert signs with newest kid
    const r2 = await reqJson(baseUrl, 'POST', '/api/radar/run', { key: 'ff_cfo_key', body: {} });
    const v2 = verifyRadarCertificate(r2.json.certificate.token, rot.json);
    assert.equal(v2.valid, true);
    assert.equal(v2.kid, rot.json.keys[0].kid);
  });

  await t.test('39. Tampered Ed25519 certificate & prefix mismatch rejected by offline verifier', async () => {
    const parts = auditCertToken.split('.');
    parts[2] = parts[2].slice(0, -2) + (parts[2].endsWith('AA') ? 'BB' : 'AA');
    const tampered = parts.join('.');
    const jwks = (await reqJson(baseUrl, 'GET', '/.well-known/jwks.json', { key: null })).json;
    const resTamper = verifyAuditCertificate(tampered, jwks);
    assert.equal(resTamper.valid, false);

    const resPrefix = verifySettlementCertificate(auditCertToken, jwks);
    assert.equal(resPrefix.valid, false);
    assert.equal(resPrefix.reason, 'PREFIX_MISMATCH');
  });

  await t.test('40. RBAC enforcement: 401 unauthenticated, 403 read-only auditor & ops role boundaries', async () => {
    const unauth = await reqJson(baseUrl, 'GET', '/api/overview', { key: null });
    assert.equal(unauth.status, 401);

    const audWrite = await reqJson(baseUrl, 'POST', '/api/rate-cards', {
      key: 'ff_auditor_key',
      body: { scac: 'TEST', carrierName: 'Blocked', mode: 'LTL' },
    });
    assert.equal(audWrite.status, 403);

    const opsFreeze = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      key: 'ff_ops_key',
      body: { active: true },
    });
    assert.equal(opsFreeze.status, 403);
  });

  await t.test('41. Regional RBAC Scoping (US_WEST only) isolates reads & blocks US_EAST access with 403', async () => {
    const invs = await reqJson(baseUrl, 'GET', '/api/invoices', { key: 'ff_us_west_key' });
    assert.equal(invs.status, 200);
    assert.ok(invs.json.invoices.length > 0);
    assert.ok(invs.json.invoices.every((i) => i.regionCode === 'US_WEST'));

    // Cross-region claim dossier blocked
    const eastDossier = await reqJson(baseUrl, 'GET', '/api/exports/claim-dossier/clm_demo_carmack_odfl', {
      key: 'ff_us_west_key',
    });
    assert.equal(eastDossier.status, 403);
    assert.equal(eastDossier.json.error, 'REGION_SCOPE_FORBIDDEN');

    // Cross-region rate card creation blocked
    const eastRc = await reqJson(baseUrl, 'POST', '/api/rate-cards', {
      key: 'ff_us_west_key',
      body: { scac: 'SAIA', carrierName: 'Saia East', mode: 'LTL', regionCode: 'US_EAST' },
    });
    assert.equal(eastRc.status, 403);
    assert.equal(eastRc.json.error, 'REGION_SCOPE_FORBIDDEN');
  });

  await t.test('42. Regional RBAC Scoping in CSV & HTML Exports guarantees zero cross-region leakage', async () => {
    const csv = await reqJson(baseUrl, 'GET', '/api/exports/invoices.csv', { key: 'ff_us_west_key' });
    assert.equal(csv.status, 200);
    assert.ok(!csv.text.includes('INV-ODFL-2026-8841'));
    assert.ok(csv.text.includes('INV-UPS-2026-1101'));

    const html = await reqJson(baseUrl, 'GET', '/api/exports/audit-pack.html', { key: 'ff_us_west_key' });
    assert.equal(html.status, 200);
    assert.ok(!html.text.includes('INV-ODFL-2026-8841'));
  });

  await t.test('43. 7-Year AES-256-GCM AAD Vault encrypts & decrypts BOL/POD with verified SHA-256', async () => {
    const st = await reqJson(baseUrl, 'POST', '/api/vault', {
      key: 'ff_ops_key',
      body: {
        carrierId: 'rc_ups_west',
        docType: 'WI_CERTIFICATE',
        title: 'UPS Dim Scan Verification Ticket',
        content: 'VERIFIED-DIM-24x18x16-CONTRACT-166',
        legalHold: true,
      },
    });
    assert.equal(st.status, 201);
    vaultDocId = st.json.document.id;

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/decrypt`, { key: 'ff_cfo_key', body: {} });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.content, 'VERIFIED-DIM-24x18x16-CONTRACT-166');
  });

  await t.test('44. Vault KEK Rotation transparently re-wraps carrier DEKs & preserves decryption', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', { key: 'ff_cfo_key', body: {} });
    assert.equal(rot.status, 200);
    assert.ok(rot.json.rewrappedCarrierDeks >= 2);

    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/decrypt`, { key: 'ff_cfo_key', body: {} });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.content, 'VERIFIED-DIM-24x18x16-CONTRACT-166');
  });

  await t.test('45. Vault ciphertext/AAD tamper detection raises 422 VAULT_TAMPER_DETECTED', async () => {
    const doc = server._store.getState().vault.documents.find((d) => d.id === vaultDocId);
    const origCt = doc.ctHex;
    doc.ctHex = (origCt.startsWith('ff') ? '00' : 'ff') + origCt.slice(2);
    const dec = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/decrypt`, { key: 'ff_cfo_key', body: {} });
    assert.equal(dec.status, 422);
    assert.equal(dec.json.error, 'VAULT_TAMPER_DETECTED');
    doc.ctHex = origCt;
  });

  await t.test('46. Vault Legal Hold blocks shredding (409); releasing hold enables cryptographic shred (410)', async () => {
    const blocked = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/shred`, { key: 'ff_cfo_key', body: {} });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.json.error, 'VAULT_LEGAL_HOLD_ACTIVE');

    const release = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/legal-hold`, {
      key: 'ff_cfo_key',
      body: { enabled: false },
    });
    assert.equal(release.status, 200);
    assert.equal(release.json.document.legalHold, false);

    const shredded = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/shred`, {
      key: 'ff_cfo_key',
      body: { reason: 'Dispute resolved and statutory hold cleared' },
    });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.document.shredded, true);

    const decGone = await reqJson(baseUrl, 'POST', `/api/vault/${vaultDocId}/decrypt`, { key: 'ff_cfo_key', body: {} });
    assert.equal(decGone.status, 410);
    assert.equal(decGone.json.error, 'VAULT_DOCUMENT_SHREDDED');
  });

  await t.test('47. Carrier Dispute Portal auth rejects wrong PIN (401) & issues FFCP1 token on valid PIN', async () => {
    const bad = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
      key: null,
      body: { inviteId: 'inv_demo_carrier_ups', pin: '000000' },
    });
    assert.equal(bad.status, 401);

    const ok = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
      key: null,
      body: { inviteId: 'inv_demo_carrier_ups', pin: '749215' },
    });
    assert.equal(ok.status, 200);
    assert.ok(ok.json.token.startsWith('FFCP1.'));
    portalToken = ok.json.token;
    portalJti = ok.json.jti;
  });

  await t.test('48. Carrier Portal zero-leakage scoping & anti-IDOR across carriers (403)', async () => {
    const sum = await reqJson(baseUrl, 'GET', '/api/portal/summary', { key: null, token: portalToken });
    assert.equal(sum.status, 200);
    assert.equal(sum.json.carrier.scac, 'UPSN');
    assert.ok(sum.json.disputedInvoices.every((i) => i.invoiceNumber.includes('UPS')));
    assert.ok(!JSON.stringify(sum.json).includes('ODFL'));
    assert.ok(!JSON.stringify(sum.json).includes('MAEU'));

    // Cross-carrier IDOR attempt on ODFL invoice blocked
    const idor = await reqJson(baseUrl, 'POST', '/api/portal/respond', {
      key: null,
      token: portalToken,
      body: { invoiceId: 'finv_odfl_reclass', responseType: 'CREDIT_MEMO_OFFER', notes: 'IDOR probe' },
    });
    assert.equal(idor.status, 403);
    assert.equal(idor.json.error, 'CARRIER_SCOPE_FORBIDDEN');
  });

  await t.test('49. Carrier Portal credit-memo response succeeds & Admin JTI revocation invalidates token (401)', async () => {
    const resp = await reqJson(baseUrl, 'POST', '/api/portal/respond', {
      key: null,
      token: portalToken,
      body: {
        invoiceId: 'finv_ups_dim_gsr',
        responseType: 'CREDIT_MEMO_OFFER',
        creditMemoRef: 'CM-UPSN-88412',
        offeredCreditCents: 9818,
        notes: 'Full DIM + GSR credit memo approved.',
      },
    });
    assert.equal(resp.status, 201);
    assert.equal(resp.json.response.creditMemoRef, 'CM-UPSN-88412');

    const rev = await reqJson(baseUrl, 'POST', '/api/portal/revoke', {
      key: 'ff_cfo_key',
      body: { jti: portalJti, reason: 'Session complete' },
    });
    assert.equal(rev.status, 200);

    const afterRev = await reqJson(baseUrl, 'GET', '/api/portal/summary', { key: null, token: portalToken });
    assert.equal(afterRev.status, 401);
    assert.equal(afterRev.json.error, 'PORTAL_TOKEN_REVOKED');
  });

  await t.test('50. Hardened Protocol-First SSRF Guard blocks dangerous schemes, metadata, private & obfuscated IPs', async () => {
    const blockedUrls = [
      'file:///etc/passwd',
      'ftp://1.2.3.4/file',
      'gopher://127.0.0.1:6379/_INFO',
      'http://user:pass@example.com/hook',
      'http://2130706433/hook',
      'http://0x7f000001/hook',
      'http://0177.0.0.1/hook',
      'http://169.254.169.254/latest/meta-data',
      'http://metadata.google.internal/computeMetadata/v1/',
      'http://10.0.0.5/internal',
      'http://192.168.1.10/admin',
      'http://[::1]/hook',
      'http://[::ffff:127.0.0.1]/hook',
    ];
    for (const u of blockedUrls) {
      const check = validateOutboundUrl(u, { allowLocalhost: false });
      assert.equal(check.allowed, false, `Expected SSRF block for ${u}`);
    }
    assert.equal(validateOutboundUrl('https://erp.acme-logistics.example/webhooks/freight').allowed, true);
  });

  await t.test('51. Live HMAC-SHA256 Webhook delivery, signature verification & Express middleware', async () => {
    const wh = await reqJson(baseUrl, 'POST', '/api/webhooks', {
      key: 'ff_cfo_key',
      body: { name: 'ERP AP Sync', url: `${hookUrl}/hook`, events: ['*'] },
    });
    assert.equal(wh.status, 201);
    webhookId = wh.json.webhook.id;
    webhookOldSecret = wh.json.webhook.secret;

    // Trigger live webhook via invoice certification
    const shpW = await reqJson(baseUrl, 'POST', '/api/shipments', {
      key: 'ff_ops_key',
      body: {
        rateCardId: customRateCardId,
        regionCode: 'US_WEST',
        bolNumber: 'BOL-HOOK-01',
        proNumber: 'PRO-HOOK-01',
        actualWeightLbs: 300,
        contractedLinehaulCents: 25000,
        podSigned: true,
      },
    });
    await reqJson(baseUrl, 'POST', '/api/invoices/audit', {
      key: 'ff_ops_key',
      body: {
        shipmentId: shpW.json.shipment.id,
        invoiceNumber: 'INV-HOOK-01',
        invoiceIssuedDate: '2026-12-05',
        billedLinehaulCents: 25000,
        billedFscCents: 6250,
      },
    });

    assert.ok(receivedHooks.length >= 1);
    const last = receivedHooks[receivedHooks.length - 1];
    assert.equal(
      verifyWebhookSignature({
        rawBody: last.rawBody,
        timestamp: last.headers['x-freightforge-timestamp'],
        signatureHeader: last.headers['x-freightforge-signature'],
        secret: webhookOldSecret,
      }),
      true
    );

    // Express middleware test (valid + invalid)
    const mw = freightForgeWebhookMiddleware({ secret: webhookOldSecret });
    let nextCalled = false;
    mw({ rawBody: last.rawBody, headers: last.headers }, { status: () => ({ json: () => {} }) }, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);

    let errStatus = 0;
    mw(
      { rawBody: last.rawBody + 'tamper', headers: last.headers },
      { status: (s) => ({ json: () => { errStatus = s; } }) },
      () => {}
    );
    assert.equal(errStatus, 401);
  });

  await t.test('52. Webhook Secret Rotation dual-signs (grace period) & Failed Delivery Replay succeeds', async () => {
    const rot = await reqJson(baseUrl, 'POST', `/api/webhooks/${webhookId}/rotate-secret`, {
      key: 'ff_cfo_key',
      body: {},
    });
    assert.equal(rot.status, 200);
    webhookNewSecret = rot.json.webhook.secret;

    hookShouldFail = true;
    const shpFail = await reqJson(baseUrl, 'POST', '/api/shipments', {
      key: 'ff_ops_key',
      body: {
        rateCardId: customRateCardId,
        regionCode: 'US_WEST',
        bolNumber: 'BOL-HOOK-FAIL',
        proNumber: 'PRO-HOOK-FAIL',
        actualWeightLbs: 200,
        contractedLinehaulCents: 18000,
        podSigned: true,
      },
    });
    await reqJson(baseUrl, 'POST', '/api/invoices/audit', {
      key: 'ff_ops_key',
      body: {
        shipmentId: shpFail.json.shipment.id,
        invoiceNumber: 'INV-HOOK-FAIL',
        invoiceIssuedDate: '2026-12-05',
        billedLinehaulCents: 18000,
        billedFscCents: 4500,
      },
    });

    const lastDual = receivedHooks[receivedHooks.length - 1];
    // Both old and new secret verify during 24h grace period!
    assert.equal(
      verifyWebhookSignature({
        rawBody: lastDual.rawBody,
        timestamp: lastDual.headers['x-freightforge-timestamp'],
        signatureHeader: lastDual.headers['x-freightforge-signature'],
        secret: webhookOldSecret,
      }),
      true
    );
    assert.equal(
      verifyWebhookSignature({
        rawBody: lastDual.rawBody,
        timestamp: lastDual.headers['x-freightforge-timestamp'],
        signatureHeader: lastDual.headers['x-freightforge-signature'],
        secret: webhookNewSecret,
      }),
      true
    );

    const whState = await reqJson(baseUrl, 'GET', '/api/webhooks', { key: 'ff_cfo_key' });
    const failedDel = whState.json.deliveries.find((d) => d.status === 'FAILED');
    assert.ok(failedDel);

    hookShouldFail = false;
    const replayed = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${failedDel.id}/replay`, {
      key: 'ff_cfo_key',
      body: {},
    });
    assert.equal(replayed.status, 200);
    assert.equal(replayed.json.delivery.status, 'DELIVERED');
  });

  await t.test('53. Real-time SSE Event Stream emits connected & live broadcast frames', async () => {
    const chunks = [];
    const controller = new AbortController();
    const ssePromise = (async () => {
      const res = await fetch(`${baseUrl}/api/events?apiKey=ff_admin_key`, { signal: controller.signal });
      assert.equal(res.status, 200);
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const txt = decoder.decode(value);
        chunks.push(txt);
        if (chunks.join('').includes('event: radar.evaluated')) {
          controller.abort();
          break;
        }
      }
    })().catch(() => {});

    await new Promise((r) => setTimeout(r, 120));
    await reqJson(baseUrl, 'POST', '/api/radar/run', { key: 'ff_cfo_key', body: {} });
    await ssePromise;
    const combined = chunks.join('');
    assert.ok(combined.includes('event: connected'));
    assert.ok(combined.includes('event: radar.evaluated'));
  });

  await t.test('54. Raw UTF-8 BOM CSV exports neutralize Excel/Sheets formula injection', async () => {
    // Inject a formula-injection carrier name & verify CSV neutralizes it
    await reqJson(baseUrl, 'POST', '/api/rate-cards', {
      key: 'ff_admin_key',
      body: { scac: 'INJC', carrierName: '=CMD("calc")', mode: 'LTL', regionCode: 'US_WEST' },
    });
    const scCsv = await reqJson(baseUrl, 'GET', '/api/exports/carrier-scorecard.csv');
    assert.equal(scCsv.status, 200);
    assert.deepEqual([...scCsv.rawBuf.subarray(0, 3)], [0xef, 0xbb, 0xbf]);
    assert.ok(scCsv.text.includes("'=CMD"));

    for (const p of ['/api/exports/invoices.csv', '/api/exports/claims.csv', '/api/exports/journal-entries.csv']) {
      const r = await reqJson(baseUrl, 'GET', p);
      assert.equal(r.status, 200);
      assert.deepEqual([...r.rawBuf.subarray(0, 3)], [0xef, 0xbb, 0xbf]);
    }
  });

  await t.test('55. Formal Claim Demand Dossier & XSS-safe A4 Audit Pack HTML escape scripts cleanly', async () => {
    const dos = await reqJson(baseUrl, 'GET', '/api/exports/claim-dossier/clm_demo_carmack_odfl');
    assert.equal(dos.status, 200);
    assert.ok(dos.text.includes('FREIGHTFORGE FORMAL CARRIER CLAIM'));
    assert.ok(dos.text.includes('49 U.S.C. § 14706'));

    // Create claim with XSS attempt in reason & verify HTML escapes it
    await reqJson(baseUrl, 'POST', '/api/claims', {
      key: 'ff_ops_key',
      body: {
        claimNumber: 'CLM-<script>alert(1)</script>',
        claimType: 'OVERCHARGE_SHORT_PAY',
        invoiceId: 'finv_ups_dim_gsr',
        claimedAmountCents: 1000,
        reason: '<img src=x onerror=alert(1)>',
      },
    });
    const html = await reqJson(baseUrl, 'GET', '/api/exports/audit-pack.html');
    assert.equal(html.status, 200);
    assert.ok(!html.text.includes('<script>alert(1)</script>'));
    assert.ok(html.text.includes('&lt;SCRIPT&gt;'));
  });

  await t.test('56. Official SDK Client & Express 451 requireFreightAuditCleared middleware', async () => {
    const client = new FreightForgeClient({ baseUrl, apiKey: 'ff_admin_key' });
    const health = await client.getHealth();
    assert.equal(health.ok, true);

    const mw = requireFreightAuditCleared({ baseUrl, apiKey: 'ff_admin_key' });
    let blockedStatus = 0;
    let blockedPayload = null;
    await mw(
      { query: { invoiceId: 'finv_maeu_osra_violation' } },
      { status: (s) => ({ json: (p) => { blockedStatus = s; blockedPayload = p; } }) },
      () => { assert.fail('Should block OSRA-invalid invoice'); }
    );
    assert.equal(blockedStatus, 451);
    assert.equal(blockedPayload.error, 'FREIGHT_AP_RELEASE_BLOCKED');

    let passed = false;
    await mw(
      { query: { invoiceId: 'finv_xpo_clean' } },
      { status: () => ({ json: () => {} }) },
      () => { passed = true; }
    );
    assert.equal(passed, true);
  });

  await t.test('57. Official Async CLI (calc-dim-nmfc, lint-invoice, ap-gate, verify-cert) exit codes 0 & 2', async () => {
    const dim = await runCli(['calc-dim-nmfc', '--length=24', '--width=18', '--height=16', '--weight=14', '--contract-div=166', '--billed-div=139']);
    assert.equal(dim.code, 0);
    assert.equal(JSON.parse(dim.stdout).excessDimWeightLbs, 8);

    const lintBad = await runCli(['lint-invoice', '--mode=OCEAN_DRAYAGE', '--lfd=2026-10-01', '--returned=2026-10-05', '--issued=2026-11-20']);
    assert.equal(lintBad.code, 2);

    const lintOk = await runCli(['lint-invoice', '--mode=PARCEL', '--contract-div=166', '--billed-div=166']);
    assert.equal(lintOk.code, 0);

    const gatePass = await runCli(['ap-gate', '--invoice=finv_xpo_clean', `--url=${baseUrl}`, '--key=ff_admin_key']);
    assert.equal(gatePass.code, 0);

    const gateBlock = await runCli(['ap-gate', '--invoice=finv_maeu_osra_violation', `--url=${baseUrl}`, '--key=ff_admin_key']);
    assert.equal(gateBlock.code, 2);

    const certOk = await runCli(['verify-cert', auditCertToken, '--prefix=FFAU1', `--url=${baseUrl}`]);
    assert.equal(certOk.code, 0);

    const certBad = await runCli(['verify-cert', auditCertToken, '--prefix=FFST1', `--url=${baseUrl}`]);
    assert.equal(certBad.code, 2);
  });

  await t.test('58. Strict Prototype Pollution Guard rejects __proto__ / constructor payloads with 400', async () => {
    const pol = await reqJson(baseUrl, 'POST', '/api/rate-cards', {
      body: '{"scac":"EVIL","carrierName":"Evil","__proto__":{"polluted":true}}',
    });
    assert.equal(pol.status, 400);
    assert.equal(pol.json.error, 'PROTOTYPE_POLLUTION_BLOCKED');
    assert.equal(({}).polluted, undefined);
  });

  await t.test('59. Strict CSP Hygiene, Public Widget endpoints & 100% UI-to-API Route Parity', async () => {
    const idx = await reqJson(baseUrl, 'GET', '/', { key: null });
    assert.equal(idx.status, 200);
    assert.ok(!idx.text.includes('onclick='));
    assert.ok(!idx.text.includes('onsubmit='));
    assert.ok(!/<script>[\s\S]+<\/script>/i.test(idx.text));

    const ptl = await reqJson(baseUrl, 'GET', '/portal', { key: null });
    assert.equal(ptl.status, 200);
    assert.ok(!ptl.text.includes('onclick='));

    const wjs = await reqJson(baseUrl, 'GET', '/widget.js', { key: null });
    assert.equal(wjs.status, 200);
    assert.ok(wjs.text.includes('attachShadow'));

    const wp = await reqJson(baseUrl, 'GET', '/api/widget/posture', { key: null });
    assert.equal(wp.status, 200);
    assert.equal(wp.json.product, 'FreightForge');

    const wc = await reqJson(baseUrl, 'GET', '/api/widget/invoice-check?invoiceNumber=INV-XPO-2026-5510', { key: null });
    assert.equal(wc.status, 200);
    assert.equal(wc.json.found, true);
    assert.equal(wc.json.decision, 'PASS');

    // Verify all static API paths referenced in app.js & portal.js exist in server.js
    const serverSrc = fs.readFileSync(path.join(PRODUCT_ROOT, 'src', 'server.js'), 'utf8');
    const uiSrc =
      fs.readFileSync(path.join(PRODUCT_ROOT, 'public', 'app.js'), 'utf8') +
      fs.readFileSync(path.join(PRODUCT_ROOT, 'public', 'portal.js'), 'utf8');
    const apiMatches = [...uiSrc.matchAll(/['"](\/api\/[a-z0-9/._-]+)['"]/gi)].map((m) => m[1]);
    assert.ok(apiMatches.length >= 18);
    for (const route of new Set(apiMatches)) {
      assert.ok(serverSrc.includes(route), `UI route ${route} missing from server.js`);
    }
  });

  await t.test('60. SHA-256 Audit Chain integrity, tamper detection & AtomicStore restart persistence', async () => {
    const aud = await reqJson(baseUrl, 'GET', '/api/audit-log');
    assert.equal(aud.status, 200);
    assert.equal(aud.json.chain.valid, true);
    assert.ok(aud.json.chain.count >= 25);

    // Clone & tamper one record to verify tamper detection
    const cloned = JSON.parse(JSON.stringify(server._store.getState().auditLog));
    cloned[3].action = 'tampered.action';
    const tamperedCheck = verifyAuditChain(cloned);
    assert.equal(tamperedCheck.valid, false);
    assert.equal(tamperedCheck.reason, 'HASH_TAMPER_DETECTED');

    // Restart server from disk & verify persisted state + certificates + settlements survive
    await closeServer(server);
    server = createAppServer({ dataFile, allowLocalhostWebhooks: true });
    baseUrl = await listenServer(server);

    const ovAfter = await reqJson(baseUrl, 'GET', '/api/overview');
    assert.equal(ovAfter.status, 200);
    assert.equal(ovAfter.json.auditChain.valid, true);
    assert.equal(ovAfter.json.kpis.totalRecoveredCents, 1500000);
    assert.equal(ovAfter.json.kpis.certifiedSettlements, 1);
  });
});
