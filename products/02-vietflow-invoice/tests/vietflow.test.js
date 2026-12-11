import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  VIET_BANKS,
  generateVietQR,
  parseVietQR,
  verifyVietQRCrc,
  computeCrc16Ccitt,
  encodeQrMatrix,
  renderQrSvg,
  validateVietnamMST,
  validateTT78Serial,
  vndToVietnameseWords,
  calculateInvoiceTotals,
  validateEInvoiceReadiness,
  VietFlowClient
} from '../sdk/index.js';
import { rsComputeRemainder } from '../src/qr-encoder.js';
import { createVietFlowServer } from '../src/server.js';

test('1. EMVCo / NAPAS 247 VietQR generation, diacritic normalization, CRC-16 & round-trip parse', () => {
  // Known EMVCo CRC-16/CCITT-FALSE test vector: "123456789" -> 0x29B1
  assert.equal(computeCrc16Ccitt('123456789'), '29B1');

  const qr = generateVietQR({
    bankBin: 'VCB',
    accountNumber: '1028866998',
    amount: 15400000,
    description: 'Thanh toán Hóa đơn Đợt 1 — Công ty Minh Khang',
    billNumber: 'INV-2026-0001'
  });

  assert.equal(qr.type, 'DYNAMIC');
  assert.equal(qr.bank.bin, '970436');
  assert.equal(qr.amount, 15400000);
  assert.equal(verifyVietQRCrc(qr.payload), true);

  const parsed = parseVietQR(qr.payload);
  assert.equal(parsed.valid, true);
  assert.equal(parsed.crcValid, true);
  assert.equal(parsed.guid, 'A000000727');
  assert.equal(parsed.bankBin, '970436');
  assert.equal(parsed.accountNumber, '1028866998');
  assert.equal(parsed.serviceCode, 'QRIBFTTA');
  assert.equal(parsed.currency, '704');
  assert.equal(parsed.amount, 15400000);
  assert.equal(parsed.countryCode, 'VN');
  assert.equal(parsed.billNumber, 'INV-2026-0001');
  assert.equal(parsed.description, 'Thanh toan Hoa don Dot 1 Cong ty Minh Khang');

  // Tampering a single character must fail CRC verification
  const tampered = qr.payload.slice(0, 10) + (qr.payload[10] === '1' ? '2' : '1') + qr.payload.slice(11);
  assert.equal(verifyVietQRCrc(tampered), false);

  // Static QR (no amount)
  const staticQr = generateVietQR({ bankBin: '970407', accountNumber: '190366688899' });
  assert.equal(staticQr.type, 'STATIC');
  assert.equal(parseVietQR(staticQr.payload).initiationMethod, 'STATIC');
  assert.ok(VIET_BANKS.length >= 25);
});

test('2. Pure-JS ISO/IEC 18004 QR Code Matrix, Reed-Solomon & SVG rendering', () => {
  // Verify known ISO/IEC 18004 Annex I Reed-Solomon vector for Version 1-M:
  // Data codewords (16 bytes) -> 10 EC bytes
  const sampleData = new Uint8Array([32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17]);
  const ec = rsComputeRemainder(sampleData, 10);
  assert.deepEqual(Array.from(ec), [196, 35, 39, 119, 235, 215, 231, 226, 93, 23]);

  // Generate real VietQR payload and encode to QR matrix + SVG
  const qrPayload = generateVietQR({
    bankBin: '970436',
    accountNumber: '1028866998',
    amount: 25000000,
    description: 'TT HD INV-2026-0099'
  }).payload;

  const matrix = encodeQrMatrix(qrPayload);
  assert.equal(matrix.size, 21 + 4 * (matrix.version - 1));
  assert.equal(matrix.ecLevel, 'M');
  // Top-left finder pattern center (3,3) must be dark, (1,1) light, (0,0) dark
  assert.equal(matrix.modules[0][0], 1);
  assert.equal(matrix.modules[1][1], 0);
  assert.equal(matrix.modules[3][3], 1);
  // Mandatory dark module at (size - 8, 8)
  assert.equal(matrix.modules[matrix.size - 8][8], 1);

  const svgRes = renderQrSvg(qrPayload, { sizePx: 220, title: 'VietQR Test' });
  assert.ok(svgRes.svg.startsWith('<svg xmlns="http://www.w3.org/2000/svg"'));
  assert.ok(svgRes.svg.includes('<path d="'));
  assert.ok(svgRes.svg.endsWith('</svg>'));

  // Test longer payload triggering Version >= 7 (tests 18-bit version info blocks)
  const longText = '0'.repeat(130);
  const longMatrix = encodeQrMatrix(longText);
  assert.ok(longMatrix.version >= 7);
});

test('3. Official Vietnam MST (Mã Số Thuế) GDT modulo-11 checksum & TT78 Serial validation', () => {
  // Real public Vietnam enterprise MSTs
  assert.equal(validateVietnamMST('0100112437').valid, true);
  assert.equal(validateVietnamMST('0100112437').type, 'ENTERPRISE');
  assert.equal(validateVietnamMST('0300588569').valid, true);

  // 13-digit branch MST
  const branch = validateVietnamMST('0100112437-001');
  assert.equal(branch.valid, true);
  assert.equal(branch.type, 'BRANCH');
  assert.equal(branch.normalized, '0100112437-001');

  // Invalid check digit
  assert.equal(validateVietnamMST('0100112438').valid, false);
  // Invalid branch 000
  assert.equal(validateVietnamMST('0100112437-000').valid, false);
  // Invalid length
  assert.equal(validateVietnamMST('12345').valid, false);

  // TT78 invoice serials
  const s1 = validateTT78Serial('1C26TAA');
  assert.equal(s1.valid, true);
  assert.equal(s1.year, 2026);
  assert.equal(s1.hasTaxAuthorityCode, true);

  assert.equal(validateTT78Serial('2K26TBB').valid, true);
  assert.equal(validateTT78Serial('INVALID-99').valid, false);
});

test('4. Vietnamese Accounting Amount-in-Words & Multi-Rate VAT Calculation', () => {
  assert.equal(vndToVietnameseWords(0), 'Không đồng.');
  assert.equal(vndToVietnameseWords(15400000), 'Mười lăm triệu bốn trăm nghìn đồng chẵn.');
  assert.equal(vndToVietnameseWords(21005000), 'Hai mươi mốt triệu không trăm lẻ năm nghìn đồng chẵn.');
  assert.equal(vndToVietnameseWords(1000000000), 'Một tỷ đồng chẵn.');
  assert.equal(vndToVietnameseWords(1250500), 'Một triệu hai trăm năm mươi nghìn năm trăm đồng.');

  // Mixed VAT rates (8%, 10%, KCT) with discount
  const calc = calculateInvoiceTotals([
    { name: 'Website Dev', unit: 'Gói', quantity: 1, unit_price: 20000000, discount_rate: 10, vat_rate: '8' },
    { name: 'Consulting', unit: 'Buổi', quantity: 2, unit_price: 5000000, discount_rate: 0, vat_rate: '10' },
    { name: 'Software License', unit: 'License', quantity: 1, unit_price: 12000000, discount_rate: 0, vat_rate: 'KCT' }
  ]);

  // Line 1: 20M - 10% = 18M, VAT 8% = 1.44M
  // Line 2: 10M, VAT 10% = 1M
  // Line 3: 12M, KCT = 0
  assert.equal(calc.total_discount, 2000000);
  assert.equal(calc.subtotal, 40000000);
  assert.equal(calc.total_tax, 2440000);
  assert.equal(calc.grand_total, 42440000);
  assert.equal(calc.vat_breakdown.length, 3);
});

test('5. Nghị định 123 / TT78 E-Invoice Pre-Validation Engine', () => {
  const validSeller = {
    company_name: 'CÔNG TY TNHH VIỆT FLOW',
    mst: '0100112437',
    address: 'TP. Hồ Chí Minh',
    default_serial: '1C26TAA'
  };

  const goodInvoice = {
    doc_type: 'INVOICE',
    serial: '1C26TAA',
    issue_date: '2026-12-04',
    due_date: '2026-12-18',
    currency: 'VND',
    payment_method: 'CK',
    buyer: { name: 'Công ty CP Vinamilk', mst: '0300588569', address: 'Quận 7, TP.HCM', is_company: true },
    items: [{ name: 'Dịch vụ SaaS', unit: 'Tháng', quantity: 1, unit_price: 10000000, vat_rate: '8' }]
  };

  const okReport = validateEInvoiceReadiness(goodInvoice, validSeller);
  assert.equal(okReport.ready_for_einvoice, true);
  assert.equal(okReport.score, 100);
  assert.equal(okReport.errors.length, 0);

  // Cash payment >= 5M triggers non-cash VAT deduction warning; bad buyer MST + missing FX rate for USD triggers errors
  const badInvoice = {
    doc_type: 'INVOICE',
    serial: 'BAD-SERIAL',
    issue_date: '2026-12-10',
    due_date: '2026-12-01',
    currency: 'USD',
    exchange_rate: 0,
    payment_method: 'TM',
    buyer: { name: 'Công ty Sai MST', mst: '0300588560', is_company: true },
    items: [{ name: 'Item X', unit: 'Gói', quantity: 1, unit_price: 500, vat_rate: '12' }]
  };
  const badReport = validateEInvoiceReadiness(badInvoice, validSeller);
  assert.equal(badReport.ready_for_einvoice, false);
  const errorCodes = badReport.errors.map((e) => e.code);
  assert.ok(errorCodes.includes('SERIAL_TT78_INVALID'));
  assert.ok(errorCodes.includes('BUYER_MST_INVALID'));
  assert.ok(errorCodes.includes('ITEM_VAT_UNSUPPORTED'));
  assert.ok(errorCodes.includes('FX_RATE_REQUIRED'));
  assert.ok(errorCodes.includes('DUE_BEFORE_ISSUE'));

  // Cash payment >= 5,000,000 VND warning check
  const cashInvoice = { ...goodInvoice, payment_method: 'TM' };
  const cashReport = validateEInvoiceReadiness(cashInvoice, validSeller);
  assert.equal(cashReport.ready_for_einvoice, true);
  assert.ok(cashReport.warnings.some((w) => w.code === 'NON_CASH_VAT_COMPLIANCE'));
});

test('6. End-to-End HTTP REST API, Auth, Quote→Invoice Conversion, Payment Reconciliation & Exports', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vietflow-test-'));
  const dataPath = path.join(tmpDir, 'state.json');
  const apiKey = 'vf_test_secret_key';
  const { server } = createVietFlowServer({ dataPath, apiKey });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // Public health check works without API key
    const healthRes = await fetch(`${baseUrl}/api/health`);
    assert.equal(healthRes.status, 200);
    const health = await healthRes.json();
    assert.equal(health.ok, true);

    // Static Studio UI loads cleanly
    const uiRes = await fetch(`${baseUrl}/`);
    assert.equal(uiRes.status, 200);
    assert.ok((await uiRes.text()).includes('VietFlow Invoice'));

    // Protected /api/v1/* rejects unauthorized calls
    const unauthRes = await fetch(`${baseUrl}/api/v1/metrics`);
    assert.equal(unauthRes.status, 401);

    // Authenticated SDK client
    const client = new VietFlowClient({ baseUrl, apiKey });

    // 1. Create Quote
    const quoteRes = await client.createDocument({
      doc_type: 'QUOTE',
      buyer: { name: 'Công ty TNHH Test Alpha', mst: '0100112437', address: 'Quận 1, TP.HCM' },
      items: [{ name: 'Triển khai ERP', unit: 'Gói', quantity: 1, unit_price: 10000000, vat_rate: '8' }]
    });
    assert.equal(quoteRes.document.doc_type, 'QUOTE');
    assert.equal(quoteRes.document.grand_total, 10800000);

    // 2. Convert Quote -> Invoice
    const invRes = await client.convertDocument(quoteRes.document.id, 'INVOICE');
    const invoiceId = invRes.document.id;
    assert.equal(invRes.document.doc_type, 'INVOICE');
    assert.ok(invRes.document.doc_number.startsWith('INV-'));
    assert.equal(invRes.document.balance_due, 10800000);

    // 3. Record Partial Payment (4,800,000 VND) -> status becomes PARTIAL, balance becomes 6,000,000
    const partialRes = await client.recordPayment(invoiceId, {
      amount: 4800000,
      reference: 'FT-PARTIAL-01',
      method: 'VIETQR'
    });
    assert.equal(partialRes.document.status, 'PARTIAL');
    assert.equal(partialRes.document.balance_due, 6000000);

    // Verify dynamic VietQR reflects the remaining balance (6,000,000 VND)
    const detail = await client.getDocument(invoiceId);
    assert.equal(detail.vietqr.amount, 6000000);
    assert.equal(verifyVietQRCrc(detail.vietqr.payload), true);

    // 4. Record Final Payment (6,000,000 VND) -> status becomes PAID, balance 0
    const paidRes = await client.recordPayment(invoiceId, {
      amount: 6000000,
      reference: 'FT-FINAL-02',
      method: 'VIETQR'
    });
    assert.equal(paidRes.document.status, 'PAID');
    assert.equal(paidRes.document.balance_due, 0);

    // 5. Verify Printable A4 HTML, TT78 XML, and UTF-8 BOM CSV exports
    const authHeaders = { 'X-API-Key': apiKey };
    const printRes = await fetch(`${baseUrl}/api/v1/documents/${invoiceId}/print`, { headers: authHeaders });
    assert.equal(printRes.status, 200);
    const html = await printRes.text();
    assert.ok(html.includes('<svg xmlns="http://www.w3.org/2000/svg"'));
    assert.ok(html.includes('Mười triệu tám trăm nghìn đồng chẵn.'));

    const xmlRes = await fetch(`${baseUrl}/api/v1/documents/${invoiceId}/xml`, { headers: authHeaders });
    assert.equal(xmlRes.status, 200);
    const xml = await xmlRes.text();
    assert.ok(xml.includes('<HDon>'));
    assert.ok(xml.includes('<THTTLTSuat>'));
    assert.ok(xml.includes('<TgTTTBSo>10800000</TgTTTBSo>'));

    const csvRes = await fetch(`${baseUrl}/api/v1/documents/export.csv`, { headers: authHeaders });
    assert.equal(csvRes.status, 200);
    const csvBuf = Buffer.from(await csvRes.arrayBuffer());
    // Verify raw UTF-8 BOM bytes (EF BB BF) for Excel Vietnamese compatibility
    assert.equal(csvBuf[0], 0xef);
    assert.equal(csvBuf[1], 0xbb);
    assert.equal(csvBuf[2], 0xbf);
    const csv = csvBuf.slice(3).toString('utf8');
    assert.ok(csv.startsWith('DocNumber,Type,'));
    assert.ok(csv.includes(invRes.document.doc_number));

    // 6. Verify Metrics & Receivables Aging
    const metrics = await client.getMetrics();
    assert.ok(metrics.financials_vnd.total_invoiced > 0);
    assert.ok(metrics.financials_vnd.total_collected >= 10800000);
    assert.ok(metrics.counts.overdue_count >= 1); // Seeded INV-2026-0003 is overdue
  } finally {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('7. Customer CRM MST enforcement & VietQR HTTP generate/parse endpoints', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vietflow-test2-'));
  const dataPath = path.join(tmpDir, 'state.json');
  const { server } = createVietFlowServer({ dataPath });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // Reject customer with invalid MST checksum
    const badCust = await fetch(`${baseUrl}/api/v1/customers`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Bad MST Co', mst: '0100112439' })
    });
    assert.equal(badCust.status, 400);

    // Accept customer with valid 13-digit branch MST
    const goodCust = await fetch(`${baseUrl}/api/v1/customers`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: 'Branch Co', mst: '0100112437-002', address: 'Hà Nội' })
    });
    assert.equal(goodCust.status, 201);
    const created = await goodCust.json();
    assert.equal(created.customer.mst, '0100112437-002');

    // Generate VietQR via HTTP API and verify via parse endpoint
    const genRes = await fetch(`${baseUrl}/api/v1/vietqr/generate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        bank_bin: 'TCB',
        account_number: '1903888999',
        amount: 3250000,
        description: 'Thanh toán đợt 2'
      })
    });
    assert.equal(genRes.status, 200);
    const gen = await genRes.json();
    assert.ok(gen.svg.includes('<svg'));

    const parseRes = await fetch(`${baseUrl}/api/v1/vietqr/parse`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ payload: gen.payload })
    });
    assert.equal(parseRes.status, 200);
    const parsed = await parseRes.json();
    assert.equal(parsed.valid, true);
    assert.equal(parsed.bankBin, '970407');
    assert.equal(parsed.amount, 3250000);
    assert.equal(parsed.description, 'Thanh toan dot 2');
  } finally {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('8. Seeded workspace data boots cleanly with 100% valid MSTs and TT78 readiness', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vietflow-seed-'));
  const dataPath = path.join(tmpDir, 'state.json');
  const { server, store } = createVietFlowServer({ dataPath });

  try {
    const seller = store.getSeller();
    assert.equal(validateVietnamMST(seller.mst).valid, true);
    const docs = store.listDocuments();
    assert.ok(docs.length >= 4);
    for (const d of docs) {
      assert.equal(d.einvoice_validation.ready_for_einvoice, true, `Seed doc ${d.doc_number} must be e-invoice ready`);
    }
    // Verify file persisted atomically to disk
    assert.equal(fs.existsSync(dataPath), true);
  } finally {
    server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
