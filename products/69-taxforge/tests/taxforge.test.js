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

const { createTaxForgeServer } = require('../src/server');
const { validateTaxId, determineTaxTreatment } = require('../src/taxid-engine');
const { validateOutboundUrl, verifyAuditChain } = require('../src/security');
const {
  TaxForgeClient,
  verifyCertificateOffline,
  requireTaxComplianceGate,
  taxForgeWebhookMiddleware,
} = require('../sdk');

function httpRequest(baseUrl, method, routePath, { headers = {}, body, raw = false } = {}) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(`${baseUrl}${routePath}`);
    const payload = body === undefined ? null : typeof body === 'string' ? body : JSON.stringify(body);
    const reqHeaders = { ...headers };
    if (payload !== null && !reqHeaders['Content-Type']) {
      reqHeaders['Content-Type'] = 'application/json';
    }
    if (payload !== null) {
      reqHeaders['Content-Length'] = Buffer.byteLength(payload, 'utf8');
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
          const buf = Buffer.concat(chunks);
          if (raw) {
            return resolve({ status: res.statusCode, headers: res.headers, buffer: buf, text: buf.toString('utf8') });
          }
          const text = buf.toString('utf8');
          let json = text;
          try {
            json = text ? JSON.parse(text) : {};
          } catch {
            // keep text
          }
          resolve({ status: res.statusCode, headers: res.headers, body: json, text });
        });
      }
    );
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

describe('TaxForge Full Commercial & Indirect-Tax Verification Suite (38 tests)', () => {
  let instance;
  let baseUrl;
  let tmpDir;
  let storagePath;

  const ADMIN_KEY = 'tf_adm_demo_2026';
  const CTL_KEY = 'tf_ctl_demo_2026';
  const CPA_KEY = 'tf_cpa_demo_2026';
  const AUD_KEY = 'tf_aud_demo_2026';

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'taxforge-test-'));
    storagePath = path.join(tmpDir, 'taxforge-state.json');
    instance = createTaxForgeServer({ storagePath, allowLoopbackWebhooks: true });
    await new Promise((resolve) => instance.server.listen(0, '127.0.0.1', resolve));
    const addr = instance.server.address();
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    if (instance) await instance.close();
    if (tmpDir && fs.existsSync(tmpDir)) {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('01. Health, JWKS discovery, Public Trust Summary & Prometheus /metrics', async () => {
    const health = await httpRequest(baseUrl, 'GET', '/health');
    assert.equal(health.status, 200);
    assert.equal(health.body.status, 'ok');
    assert.equal(health.body.service, 'taxforge');
    assert.equal(health.body.auditChainValid, true);

    const jwks = await httpRequest(baseUrl, 'GET', '/.well-known/jwks.json');
    assert.equal(jwks.status, 200);
    assert.ok(Array.isArray(jwks.body.keys) && jwks.body.keys.length >= 1);
    assert.equal(jwks.body.keys[0].alg, 'EdDSA');

    const pub = await httpRequest(baseUrl, 'GET', '/api/public/trust-summary');
    assert.equal(pub.status, 200);
    assert.equal(pub.body.workspaceName, 'CloudScale SaaS Inc.');
    assert.equal(pub.body.gateDecision, 'BLOCK'); // NY unregistered cliff seeded!

    const metrics = await httpRequest(baseUrl, 'GET', '/metrics', { raw: true });
    assert.equal(metrics.status, 200);
    assert.match(metrics.text, /taxforge_nexus_unregistered_exceeded 1/);
  });

  it('02. Seeded demo workspace overview & multi-jurisdiction nexus distribution', async () => {
    const ov = await httpRequest(baseUrl, 'GET', '/api/overview', { headers: { 'X-API-Key': ADMIN_KEY } });
    assert.equal(ov.status, 200);
    assert.equal(ov.body.kpis.unregisteredExceededCount, 1); // US-NY
    assert.equal(ov.body.kpis.approaching80Count, 1); // US-WA at 86%
    assert.equal(ov.body.kpis.registeredCount, 2); // US-TX & EU-FR
    assert.equal(ov.body.kpis.returnsRemitted, 1); // ret_tx_2026_q3
    assert.ok(ov.body.kpis.totalExposureCents > 0);
  });

  it('03. Strict RBAC enforcement (401 unauth, 403 auditor write, 403 reviewer KEK/JWKS rotate)', async () => {
    const unauth = await httpRequest(baseUrl, 'GET', '/api/overview');
    assert.equal(unauth.status, 401);
    assert.equal(unauth.body.code, 'UNAUTHORIZED');

    const audWrite = await httpRequest(baseUrl, 'POST', '/api/transactions', {
      headers: { 'X-API-Key': AUD_KEY },
      body: { buyerCountry: 'US', buyerState: 'OR', amountCents: 10000 },
    });
    assert.equal(audWrite.status, 403);
    assert.equal(audWrite.body.code, 'FORBIDDEN');

    const revKek = await httpRequest(baseUrl, 'POST', '/api/vault/rotate-kek', {
      headers: { 'X-API-Key': CTL_KEY },
      body: {},
    });
    assert.equal(revKek.status, 403);

    const revJwks = await httpRequest(baseUrl, 'POST', '/api/jwks/rotate', {
      headers: { 'X-API-Key': CTL_KEY },
      body: {},
    });
    assert.equal(revJwks.status, 403);
  });

  it('04. EU VAT deterministic checksums (DE ISO 7064, FR Mod-97, BE Mod-97, NL, PL Mod-11)', () => {
    assert.equal(validateTaxId('EU_VAT', 'DE294817367').valid, true);
    assert.equal(validateTaxId('EU_VAT', 'DE294817368').valid, false);

    // FR: SIREN = 404833048 -> (12 + 3 * (404833048 % 97)) % 97 = (12 + 3*8) % 97 = 36 -> FR36404833048
    const frExpected = (12 + 3 * (404833048 % 97)) % 97;
    const frKey = String(frExpected).padStart(2, '0');
    assert.equal(validateTaxId('EU_VAT', `FR${frKey}404833048`).valid, true);
    assert.equal(validateTaxId('EU_VAT', 'FR00404833048').valid, false);

    // BE: 0403019261 -> 97 - (4030192 % 97)
    const beCheck = String(97 - (4030192 % 97)).padStart(2, '0');
    assert.equal(validateTaxId('EU_VAT', `BE04030192${beCheck}`).valid, true);
    assert.equal(validateTaxId('EU_VAT', 'BE0403019200').valid, false);

    // PL: 5260001246 -> weights [6,5,7,2,3,4,5,6,7]
    const plDigits = '526000124';
    const plW = [6, 5, 7, 2, 3, 4, 5, 6, 7];
    let plSum = 0;
    for (let i = 0; i < 9; i += 1) plSum += Number(plDigits[i]) * plW[i];
    const plCheck = plSum % 11;
    assert.equal(validateTaxId('EU_VAT', `PL${plDigits}${plCheck}`).valid, true);
    assert.equal(validateTaxId('EU_VAT', `PL${plDigits}${(plCheck + 1) % 10}`).valid, false);
  });

  it('05. UK VAT (Mod-97), AU ABN (Mod-89), CA GST (Luhn), VN MST (Mod-11) & US EIN validators', () => {
    // AU ABN: 51 824 753 556 is the official ATO example ABN
    assert.equal(validateTaxId('AU_ABN', '51 824 753 556').valid, true);
    assert.equal(validateTaxId('AU_ABN', '51 824 753 557').valid, false);

    // VN MST: 0315248910
    assert.equal(validateTaxId('VN_MST', '0315248910').valid, true);
    assert.equal(validateTaxId('VN_MST', '0315248911').valid, false);

    // US EIN
    assert.equal(validateTaxId('US_EIN', '84-2910452').valid, true);
    assert.equal(validateTaxId('US_EIN', '07-1234567').valid, false);
    assert.equal(validateTaxId('US_EIN', '84-0000000').valid, false);

    // UK VAT: weights [8,7,6,5,4,3,2] on 9999999 -> sum = 9*35 = 315; 315 + 73 = 388 = 4*97 -> GB999999973
    assert.equal(validateTaxId('UK_VAT', 'GB999999973').valid, true);
    assert.equal(validateTaxId('UK_VAT', 'GB999999974').valid, false);

    // CA GST: 9-digit Luhn + RT0001 -> 123456782RT0001 (check: 1+4+3+8+5+3+7+7+2 = 40 % 10 === 0)
    assert.equal(validateTaxId('CA_GST', '123456782RT0001').valid, true);
    assert.equal(validateTaxId('CA_GST', '123456783RT0001').valid, false);
  });

  it('06. Texas 80% SaaS Data Processing Taxable Base & California SaaS Exemption Math', async () => {
    const txCalc = await httpRequest(baseUrl, 'POST', '/api/tax/calculate', {
      headers: { 'X-API-Key': CTL_KEY },
      body: { buyerCountry: 'US', buyerState: 'TX', buyerType: 'B2B', amountCents: 1000000 },
    });
    assert.equal(txCalc.status, 200);
    assert.equal(txCalc.body.calculation.taxableBaseCents, 800000); // 80% of $10,000 = $8,000
    assert.equal(txCalc.body.calculation.rateBps, 825); // 8.25%
    assert.equal(txCalc.body.calculation.expectedTaxCents, 66000); // $660.00 exact integer cents
    assert.equal(txCalc.body.calculation.taxToCollectCents, 66000);

    const caCalc = await httpRequest(baseUrl, 'POST', '/api/tax/calculate', {
      headers: { 'X-API-Key': CTL_KEY },
      body: { buyerCountry: 'US', buyerState: 'CA', buyerType: 'B2B', amountCents: 1000000 },
    });
    assert.equal(caCalc.status, 200);
    assert.equal(caCalc.body.calculation.treatment, 'SAAS_NON_TAXABLE');
    assert.equal(caCalc.body.calculation.expectedTaxCents, 0);
  });

  it('07. EU Art. 196 B2B Reverse-Charge (0%) vs Invalid VAT Fallback (19%) vs B2C OSS (20%)', () => {
    const rc = determineTaxTreatment({
      sellerCountry: 'US',
      buyerCountry: 'DE',
      buyerType: 'B2B',
      amountCents: 500000,
      taxId: 'DE294817367',
    });
    assert.equal(rc.treatment, 'EU_ART_196_REVERSE_CHARGE');
    assert.equal(rc.reverseCharge, true);
    assert.equal(rc.expectedTaxCents, 0);
    assert.match(rc.invoiceLegend, /Art\. 196/);

    const badVat = determineTaxTreatment({
      sellerCountry: 'US',
      buyerCountry: 'DE',
      buyerType: 'B2B',
      amountCents: 500000,
      taxId: 'DE294817368', // invalid check digit
      sellerRegisteredInJurisdiction: true,
    });
    assert.equal(badVat.treatment, 'VAT_ID_INVALID_FALLBACK_TAXABLE');
    assert.equal(badVat.expectedTaxCents, 95000); // 19% of $5,000 = $950

    const b2c = determineTaxTreatment({
      sellerCountry: 'US',
      buyerCountry: 'FR',
      buyerType: 'B2C',
      amountCents: 200000,
      sellerRegisteredInJurisdiction: true,
    });
    assert.equal(b2c.treatment, 'EU_DESTINATION_VAT');
    assert.equal(b2c.expectedTaxCents, 40000); // 20% of $2,000 = $400
  });

  it('08. International B2B Reverse Charge (AU ABN, UK VAT, VN FCT Circular 103)', () => {
    const au = determineTaxTreatment({
      sellerCountry: 'US',
      buyerCountry: 'AU',
      buyerType: 'B2B',
      amountCents: 300000,
      taxId: '51 824 753 556',
    });
    assert.equal(au.treatment, 'INTL_B2B_REVERSE_CHARGE');
    assert.equal(au.expectedTaxCents, 0);

    const vn = determineTaxTreatment({
      sellerCountry: 'US',
      buyerCountry: 'VN',
      buyerType: 'B2B',
      amountCents: 300000,
      taxId: '0315248910',
    });
    assert.equal(vn.treatment, 'VN_B2B_FCT_SELF_ACCOUNTED');
    assert.equal(vn.reverseCharge, true);
    assert.equal(vn.expectedTaxCents, 0);
  });

  it('09. US State AND-Operator Nexus (US-CT $100k AND 200 tx) prevents false cliff on high single sale', async () => {
    // Record $150,000 in 1 single tx to CT -> Revenue >= $100k, but txCount = 1 < 200 -> MUST stay SAFE!
    const r = await httpRequest(baseUrl, 'POST', '/api/transactions', {
      headers: { 'X-API-Key': CTL_KEY },
      body: {
        externalInvoiceId: 'INV-CT-SINGLE-WHALE',
        customerId: 'cust_hartford_ins',
        customerName: 'Hartford Actuarial Inc.',
        buyerCountry: 'US',
        buyerState: 'CT',
        buyerType: 'B2B',
        periodKey: '2026-Q4',
        amountCents: 15000000,
      },
    });
    assert.equal(r.status, 201);
    assert.equal(r.body.nexusStatus.operator, 'AND');
    assert.equal(r.body.nexusStatus.economicTriggered, false);
    assert.equal(r.body.nexusStatus.status, 'SAFE');
    assert.equal(r.body.nexusCertificate, null);
  });

  it('10. Crossing Washington ($100k Revenue-Only) triggers THRESHOLD_EXCEEDED_UNREGISTERED & seals TXNX1 Cert', async () => {
    // Seeded WA is at $86,000; add $20,000 -> $106,000 >= $100,000 -> triggers TXNX1!
    const r = await httpRequest(baseUrl, 'POST', '/api/transactions', {
      headers: { 'X-API-Key': CTL_KEY },
      body: {
        externalInvoiceId: 'INV-WA-CROSS-001',
        customerId: 'cust_bellevue_cloud',
        customerName: 'Bellevue Cloud Corp.',
        buyerCountry: 'US',
        buyerState: 'WA',
        buyerType: 'B2B',
        periodKey: '2026-Q4',
        amountCents: 2000000,
      },
    });
    assert.equal(r.status, 201);
    assert.equal(r.body.nexusStatus.status, 'THRESHOLD_EXCEEDED_UNREGISTERED');
    assert.equal(r.body.nexusStatus.grossSalesCents, 10600000);
    assert.ok(r.body.nexusCertificate);
    assert.equal(r.body.nexusCertificate.version, 'TXNX1');

    const jwks = (await httpRequest(baseUrl, 'GET', '/.well-known/jwks.json')).body;
    const verified = verifyCertificateOffline(r.body.nexusCertificate, jwks);
    assert.equal(verified.valid, true);
  });

  it('11. Transaction Idempotency Replay by externalInvoiceId prevents double-counting nexus', async () => {
    const replay = await httpRequest(baseUrl, 'POST', '/api/transactions', {
      headers: { 'X-API-Key': CTL_KEY },
      body: {
        externalInvoiceId: 'INV-WA-CROSS-001',
        customerId: 'cust_bellevue_cloud',
        customerName: 'Bellevue Cloud Corp.',
        buyerCountry: 'US',
        buyerState: 'WA',
        buyerType: 'B2B',
        periodKey: '2026-Q4',
        amountCents: 2000000,
      },
    });
    assert.equal(replay.status, 200);
    assert.equal(replay.body.idempotentReplay, true);
    assert.equal(replay.body.nexusStatus.grossSalesCents, 10600000);
  });

  it('12. NOMAD State (Oregon US-OR) always stays EXEMPT_NOMAD with $0 tax', async () => {
    const r = await httpRequest(baseUrl, 'POST', '/api/transactions', {
      headers: { 'X-API-Key': CTL_KEY },
      body: {
        externalInvoiceId: 'INV-OR-001',
        customerId: 'cust_portland_dev',
        customerName: 'Portland Dev Co.',
        buyerCountry: 'US',
        buyerState: 'OR',
        buyerType: 'B2B',
        periodKey: '2026-Q4',
        amountCents: 50000000,
      },
    });
    assert.equal(r.status, 201);
    assert.equal(r.body.nexusStatus.status, 'EXEMPT_NOMAD');
    assert.equal(r.body.transaction.expectedTaxCents, 0);
  });

  it('13. Physical Nexus Activation establishes immediate nexus on $0 sales (US-PA)', async () => {
    const r = await httpRequest(baseUrl, 'POST', '/api/nexus/US-PA/physical', {
      headers: { 'X-API-Key': CTL_KEY },
      body: { active: true, reason: 'Remote W-2 Staff Engineer in Pittsburgh' },
    });
    assert.equal(r.status, 200);
    assert.equal(r.body.jurisdiction.hasPhysicalNexus, true);
    assert.equal(r.body.jurisdiction.nexusEstablished, true);
    assert.equal(r.body.jurisdiction.status, 'THRESHOLD_EXCEEDED_UNREGISTERED');

    // Clear physical nexus so it doesn't pollute later clean-gate tests unless intended
    const clear = await httpRequest(baseUrl, 'POST', '/api/nexus/US-PA/physical', {
      headers: { 'X-API-Key': CTL_KEY },
      body: { active: false, reason: 'Relocated' },
    });
    assert.equal(clear.body.jurisdiction.status, 'SAFE');
  });

  it('14. Jurisdiction Registration transitions THRESHOLD_EXCEEDED_UNREGISTERED -> REGISTERED_ACTIVE', async () => {
    const reg = await httpRequest(baseUrl, 'POST', '/api/nexus/US-WA/register', {
      headers: { 'X-API-Key': CTL_KEY },
      body: { permitNumber: 'WA-UBI-604918201', filingFrequency: 'QUARTERLY' },
    });
    assert.equal(reg.status, 200);
    assert.equal(reg.body.jurisdiction.isRegistered, true);
    assert.equal(reg.body.jurisdiction.status, 'REGISTERED_ACTIVE');
  });

  it('15. Exemption Certificate Creation, AES-256-GCM Vault Storage, Verification (TXEX1) & Tax Exemption Application', async () => {
    const created = await httpRequest(baseUrl, 'POST', '/api/exemptions', {
      headers: { 'X-API-Key': CTL_KEY },
      body: {
        customerId: 'cust_seattle_gov',
        customerName: 'City of Seattle IT Dept',
        jurisdictionCode: 'US-WA',
        formType: 'GOVERNMENT',
        exemptionReason: 'GOVERNMENT',
        exemptionNumber: 'WA-GOV-00192',
        expiresAt: new Date(Date.now() + 365 * 86400 * 1000).toISOString(),
        documentContent: 'Signed Washington Government Tax Exemption Certificate WA-GOV-00192',
      },
    });
    assert.equal(created.status, 201);
    assert.equal(created.body.exemption.effectiveStatus, 'PENDING_REVIEW');

    const verified = await httpRequest(baseUrl, 'POST', `/api/exemptions/${created.body.exemption.id}/verify`, {
      headers: { 'X-API-Key': CPA_KEY },
      body: { notes: 'Verified against WA DOR portal.' },
    });
    assert.equal(verified.status, 200);
    assert.equal(verified.body.exemption.effectiveStatus, 'VERIFIED');
    assert.equal(verified.body.certificate.version, 'TXEX1');

    // Now record a WA sale to cust_seattle_gov -> must be 0% EXEMPT_CERTIFICATE even though WA is registered & taxable!
    const sale = await httpRequest(baseUrl, 'POST', '/api/transactions', {
      headers: { 'X-API-Key': CTL_KEY },
      body: {
        externalInvoiceId: 'INV-WA-GOV-EXEMPT',
        customerId: 'cust_seattle_gov',
        customerName: 'City of Seattle IT Dept',
        buyerCountry: 'US',
        buyerState: 'WA',
        buyerType: 'B2B',
        periodKey: '2026-Q4',
        amountCents: 1000000,
      },
    });
    assert.equal(sale.status, 201);
    assert.equal(sale.body.transaction.treatment, 'EXEMPT_CERTIFICATE');
    assert.equal(sale.body.transaction.taxCollectedCents, 0);
    assert.equal(sale.body.transaction.exemptionCertId, created.body.exemption.id);
  });

  it('16. Revoking Exemption Certificate immediately restores taxable treatment on subsequent invoices', async () => {
    const exList = (await httpRequest(baseUrl, 'GET', '/api/exemptions', { headers: { 'X-API-Key': CTL_KEY } })).body.exemptions;
    const govEx = exList.find((e) => e.customerId === 'cust_seattle_gov');
    const rev = await httpRequest(baseUrl, 'POST', `/api/exemptions/${govEx.id}/revoke`, {
      headers: { 'X-API-Key': CTL_KEY },
      body: { reason: 'Audit revocation test' },
    });
    assert.equal(rev.status, 200);
    assert.equal(rev.body.exemption.effectiveStatus, 'REVOKED');

    const sale2 = await httpRequest(baseUrl, 'POST', '/api/transactions', {
      headers: { 'X-API-Key': CTL_KEY },
      body: {
        externalInvoiceId: 'INV-WA-GOV-TAXED',
        customerId: 'cust_seattle_gov',
        customerName: 'City of Seattle IT Dept',
        buyerCountry: 'US',
        buyerState: 'WA',
        buyerType: 'B2B',
        periodKey: '2026-Q4',
        amountCents: 1000000,
      },
    });
    assert.equal(sale2.status, 201);
    assert.equal(sale2.body.transaction.treatment, 'TAXABLE_COLLECT');
    assert.equal(sale2.body.transaction.taxCollectedCents, 102500); // 10.25% WA rate
  });

  it('17. Period Lock Guard (423 PERIOD_LOCKED) rejects backdated transactions into remitted US-TX 2026-Q3', async () => {
    const lockedAttempt = await httpRequest(baseUrl, 'POST', '/api/transactions', {
      headers: { 'X-API-Key': CTL_KEY },
      body: {
        externalInvoiceId: 'INV-TX-BACKDATED',
        customerId: 'cust_austin_ops',
        customerName: 'Austin Robotics Corp.',
        buyerCountry: 'US',
        buyerState: 'TX',
        buyerType: 'B2B',
        periodKey: '2026-Q3',
        amountCents: 500000,
      },
    });
    assert.equal(lockedAttempt.status, 423);
    assert.equal(lockedAttempt.body.code, 'PERIOD_LOCKED');
  });

  it('18. Strict Dual-Control SoD Filing Lock blocks self-approval (409 SELF_APPROVAL_FORBIDDEN) & seals TXFL1', async () => {
    // ret_eufr_2026_q4 was prepared by controller_tax -> self-approval must fail 409!
    const selfApprove = await httpRequest(baseUrl, 'POST', '/api/returns/ret_eufr_2026_q4/approve', {
      headers: { 'X-API-Key': CTL_KEY },
      body: { notes: 'Trying to self-approve' },
    });
    assert.equal(selfApprove.status, 409);
    assert.equal(selfApprove.body.code, 'SELF_APPROVAL_FORBIDDEN');

    // External CPA Partner approves cleanly -> LOCKED_FILED + Ed25519 TXFL1
    const cpaApprove = await httpRequest(baseUrl, 'POST', '/api/returns/ret_eufr_2026_q4/approve', {
      headers: { 'X-API-Key': CPA_KEY },
      body: { notes: 'EU OSS Q4 FR VAT reconciled to the cent.' },
    });
    assert.equal(cpaApprove.status, 200);
    assert.equal(cpaApprove.body.taxReturn.status, 'LOCKED_FILED');
    assert.equal(cpaApprove.body.certificate.version, 'TXFL1');

    const jwks = (await httpRequest(baseUrl, 'GET', '/.well-known/jwks.json')).body;
    assert.equal(verifyCertificateOffline(cpaApprove.body.certificate, jwks).valid, true);
  });

  it('19. Tax Return Remittance transition (LOCKED_FILED -> REMITTED) requires confirmation ref', async () => {
    const noRef = await httpRequest(baseUrl, 'POST', '/api/returns/ret_eufr_2026_q4/remit', {
      headers: { 'X-API-Key': CTL_KEY },
      body: { remittanceRef: '' },
    });
    assert.equal(noRef.status, 400);
    assert.equal(noRef.body.code, 'REMITTANCE_REF_REQUIRED');

    const remit = await httpRequest(baseUrl, 'POST', '/api/returns/ret_eufr_2026_q4/remit', {
      headers: { 'X-API-Key': CTL_KEY },
      body: { remittanceRef: 'EU-OSS-SEPA-2026Q4-771' },
    });
    assert.equal(remit.status, 200);
    assert.equal(remit.body.taxReturn.status, 'REMITTED');
    assert.equal(remit.body.taxReturn.remittanceRef, 'EU-OSS-SEPA-2026Q4-771');
  });

  it('20. Unreconciled Tax Variance Guard (409 TAX_VARIANCE_UNRECONCILED) resolved by Dual-Control FILING_VARIANCE Waiver', async () => {
    // US-WA 2026-Q4 has earlier unregistered sales ($106k -> taxCollected=0, expected>0) => negative variance!
    const prep = await httpRequest(baseUrl, 'POST', '/api/returns', {
      headers: { 'X-API-Key': CTL_KEY },
      body: { jurisdictionCode: 'US-WA', periodKey: '2026-Q4', notes: 'WA Q4 initial draft' },
    });
    assert.equal(prep.status, 201);
    assert.ok(prep.body.taxReturn.varianceCents < 0);

    const blockedLock = await httpRequest(baseUrl, 'POST', `/api/returns/${prep.body.taxReturn.id}/approve`, {
      headers: { 'X-API-Key': CPA_KEY },
      body: { notes: 'Should block on variance' },
    });
    assert.equal(blockedLock.status, 409);
    assert.equal(blockedLock.body.code, 'TAX_VARIANCE_UNRECONCILED');

    // Request Dual-Control FILING_VARIANCE waiver
    const wReq = await httpRequest(baseUrl, 'POST', '/api/waivers', {
      headers: { 'X-API-Key': CTL_KEY },
      body: {
        scopeType: 'FILING_VARIANCE',
        targetId: prep.body.taxReturn.id,
        justification: 'Pre-registration WA sales settled via voluntary disclosure agreement (VDA).',
      },
    });
    assert.equal(wReq.status, 201);

    // Self-approval blocked!
    const wSelf = await httpRequest(baseUrl, 'POST', `/api/waivers/${wReq.body.waiver.id}/approve`, {
      headers: { 'X-API-Key': CTL_KEY },
      body: {},
    });
    assert.equal(wSelf.status, 409);
    assert.equal(wSelf.body.code, 'SELF_APPROVAL_FORBIDDEN');

    // CPA approves waiver -> TXWA1
    const wOk = await httpRequest(baseUrl, 'POST', `/api/waivers/${wReq.body.waiver.id}/approve`, {
      headers: { 'X-API-Key': CPA_KEY },
      body: { notes: 'VDA accrual documented.' },
    });
    assert.equal(wOk.status, 200);
    assert.equal(wOk.body.certificate.version, 'TXWA1');

    // Now lock succeeds!
    const lockOk = await httpRequest(baseUrl, 'POST', `/api/returns/${prep.body.taxReturn.id}/approve`, {
      headers: { 'X-API-Key': CPA_KEY },
      body: { notes: 'Approved under VDA waiver.' },
    });
    assert.equal(lockOk.status, 200);
    assert.equal(lockOk.body.taxReturn.status, 'LOCKED_FILED');
  });

  it('21. Compliance Gate blocks unregistered US-NY cliff (409 BLOCK) & allows after NEXUS_GRACE_PERIOD Dual-Control Waiver', async () => {
    const blocked = await httpRequest(baseUrl, 'POST', '/api/gate/evaluate', {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {},
    });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.body.decision, 'BLOCK');
    assert.ok(blocked.body.blockers.some((b) => b.jurisdictionCode === 'US-NY' && b.code === 'UNREGISTERED_NEXUS_EXCEEDED'));

    // Scoped check for US-TX is ALLOW!
    const txAllowed = await httpRequest(baseUrl, 'POST', '/api/gate/evaluate', {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { jurisdictionCode: 'US-TX' },
    });
    assert.equal(txAllowed.status, 200);
    assert.equal(txAllowed.body.decision, 'ALLOW');

    // Issue Dual-Control NEXUS_GRACE_PERIOD waiver for US-NY
    const wReq = await httpRequest(baseUrl, 'POST', '/api/waivers', {
      headers: { 'X-API-Key': CTL_KEY },
      body: {
        scopeType: 'NEXUS_GRACE_PERIOD',
        targetId: 'US-NY',
        justification: 'NY DTF-17 registration filed; awaiting Certificate of Authority.',
      },
    });
    const wApp = await httpRequest(baseUrl, 'POST', `/api/waivers/${wReq.body.waiver.id}/approve`, {
      headers: { 'X-API-Key': CPA_KEY },
      body: { notes: '30-day grace approved.' },
    });
    assert.equal(wApp.status, 200);

    // Global gate now returns 200 ALLOW with warning!
    const allowed = await httpRequest(baseUrl, 'POST', '/api/gate/evaluate', {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {},
    });
    assert.equal(allowed.status, 200);
    assert.equal(allowed.body.decision, 'ALLOW');
    assert.ok(allowed.body.warnings.some((w) => w.code === 'NEXUS_EXCEEDED_WAIVED' && w.jurisdictionCode === 'US-NY'));
  });

  it('22. Proactive Tax Radar Sweep reports NY exposure & expiring WA exemption certificate', async () => {
    const radar = await httpRequest(baseUrl, 'POST', '/api/radar/sweep', {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {},
    });
    assert.equal(radar.status, 200);
    assert.ok(radar.body.alerts.unregisteredExceeded.some((n) => n.code === 'US-NY'));
    assert.ok(radar.body.alerts.expiringExemptions.some((e) => e.id === 'exm_cascadia_edu_wa'));
  });

  it('23. Workspace Posture Cert (TXPS1) & Dual-Key Ed25519 JWKS Zero-Downtime Rotation', async () => {
    const cert1 = (
      await httpRequest(baseUrl, 'POST', '/api/certificates/posture', {
        headers: { 'X-API-Key': ADMIN_KEY },
        body: {},
      })
    ).body.certificate;
    assert.equal(cert1.version, 'TXPS1');

    const rot = await httpRequest(baseUrl, 'POST', '/api/jwks/rotate', {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {},
    });
    assert.equal(rot.status, 200);
    assert.notEqual(rot.body.activeKid, cert1.kid);

    const cert2 = (
      await httpRequest(baseUrl, 'POST', '/api/certificates/posture', {
        headers: { 'X-API-Key': ADMIN_KEY },
        body: {},
      })
    ).body.certificate;
    assert.equal(cert2.kid, rot.body.activeKid);

    // Both old and new certs verify cleanly against rotated dual-key JWKS!
    const jwks = (await httpRequest(baseUrl, 'GET', '/.well-known/jwks.json')).body;
    assert.equal(verifyCertificateOffline(cert1, jwks).valid, true);
    assert.equal(verifyCertificateOffline(cert2, jwks).valid, true);

    // Tampered payload fails verification!
    const tampered = { ...cert2, payload: { ...cert2.payload, blockerCount: 999 } };
    assert.equal(verifyCertificateOffline(tampered, jwks).valid, false);
  });

  it('24. Zero-Leakage Salted-Scrypt PIN CPA Portal (TXCP1) & Instant JTI Revocation (401 TOKEN_REVOKED)', async () => {
    const badPin = await httpRequest(baseUrl, 'POST', '/api/portal/auth', {
      body: { pin: '000000' },
    });
    assert.equal(badPin.status, 401);

    const auth = await httpRequest(baseUrl, 'POST', '/api/portal/auth', {
      body: { pin: '692026' },
    });
    assert.equal(auth.status, 200);
    assert.ok(auth.body.token.startsWith('TXCP1.'));
    const token = auth.body.token;
    const jti = auth.body.jti;

    const summary = await httpRequest(baseUrl, 'GET', '/api/portal/summary', {
      headers: { 'X-Portal-Token': token },
    });
    assert.equal(summary.status, 200);
    assert.equal(summary.body.cpaFirmName, 'Summit SaaS Tax CPAs LLP');
    // Zero-leakage check: no apiKeys, signingKeys, or vault ciphertext
    assert.equal(summary.body.apiKeys, undefined);
    assert.equal(summary.body.vault, undefined);

    const retView = await httpRequest(baseUrl, 'GET', '/api/portal/returns', {
      headers: { 'X-Portal-Token': token },
    });
    assert.equal(retView.status, 200);
    assert.ok(retView.body.returns.length >= 2);

    const pack = await httpRequest(baseUrl, 'GET', '/api/portal/audit-pack', {
      headers: { 'X-Portal-Token': token },
      raw: true,
    });
    assert.equal(pack.status, 200);
    assert.match(pack.text, /TaxForge/);

    // Revoke JTI and verify instant 401 TOKEN_REVOKED
    const rev = await httpRequest(baseUrl, 'POST', '/api/portal/revoke-jti', {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { jti },
    });
    assert.equal(rev.status, 200);

    const afterRevoke = await httpRequest(baseUrl, 'GET', '/api/portal/summary', {
      headers: { 'X-Portal-Token': token },
    });
    assert.equal(afterRevoke.status, 401);
    assert.equal(afterRevoke.body.code, 'TOKEN_REVOKED');
  });

  it('25. AES-256-GCM AAD Vault: store, mandatory decrypt reason (400), decrypt & ciphertext tamper detection (422)', async () => {
    const stored = await httpRequest(baseUrl, 'POST', '/api/vault', {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {
        title: 'IRS Form 6166 Residency Certificate',
        category: 'residency_cert',
        jurisdictionCode: 'US-DE',
        plaintext: 'IRS Certified US Tax Residency Document — EIN 84-2910452',
        legalHold: true,
      },
    });
    assert.equal(stored.status, 201);
    const id = stored.body.artifact.id;

    const noReason = await httpRequest(baseUrl, 'POST', `/api/vault/${id}/decrypt`, {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { reason: 'no' },
    });
    assert.equal(noReason.status, 400);
    assert.equal(noReason.body.code, 'DECRYPT_REASON_REQUIRED');

    const okDec = await httpRequest(baseUrl, 'POST', `/api/vault/${id}/decrypt`, {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { reason: 'Annual EU VAT treaty withholding audit inspection' },
    });
    assert.equal(okDec.status, 200);
    assert.equal(okDec.body.artifact.plaintext, 'IRS Certified US Tax Residency Document — EIN 84-2910452');

    // Tamper ciphertext in memory -> 422 VAULT_INTEGRITY_ERROR
    const rawArt = instance.state.vault.artifacts.find((a) => a.id === id);
    const origCt = rawArt.ciphertext;
    const buf = Buffer.from(origCt, 'base64');
    buf[0] ^= 0xff;
    rawArt.ciphertext = buf.toString('base64');

    const tamperedDec = await httpRequest(baseUrl, 'POST', `/api/vault/${id}/decrypt`, {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { reason: 'Testing AES-GCM tamper detection' },
    });
    assert.equal(tamperedDec.status, 422);
    assert.equal(tamperedDec.body.code, 'VAULT_INTEGRITY_ERROR');

    // Restore ciphertext for subsequent KEK test
    rawArt.ciphertext = origCt;
  });

  it('26. Vault Zero-Downtime KEK Rotation, Statutory 7-Yr Legal Hold (409) & Crypto-Shredding (410)', async () => {
    const stored = await httpRequest(baseUrl, 'POST', '/api/vault', {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {
        title: 'Temporary Draft Exemption Scan',
        category: 'exemption_cert',
        jurisdictionCode: 'US-TX',
        plaintext: 'Temporary draft resale certificate scan',
        legalHold: true,
      },
    });
    const id = stored.body.artifact.id;

    const rot = await httpRequest(baseUrl, 'POST', '/api/vault/rotate-kek', {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {},
    });
    assert.equal(rot.status, 200);
    assert.equal(rot.body.activeKekId, 'kek_v2');
    assert.ok(rot.body.rewrappedCount >= 3);

    // Decrypt still works seamlessly after KEK rotation!
    const dec = await httpRequest(baseUrl, 'POST', `/api/vault/${id}/decrypt`, {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { reason: 'Post-KEK-rotation integrity check' },
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.body.artifact.kekId, 'kek_v2');

    // Legal hold blocks shredding (409)
    const blockedShred = await httpRequest(baseUrl, 'POST', `/api/vault/${id}/shred`, {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { reason: 'Attempt shred under hold' },
    });
    assert.equal(blockedShred.status, 409);
    assert.equal(blockedShred.body.code, 'LEGAL_HOLD_ACTIVE');

    // Release legal hold & shred -> subsequent decrypt returns 410 ARTIFACT_SHREDDED
    await httpRequest(baseUrl, 'POST', `/api/vault/${id}/legal-hold`, {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { legalHold: false, reason: 'Superseded draft released' },
    });
    const shredded = await httpRequest(baseUrl, 'POST', `/api/vault/${id}/shred`, {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { reason: 'GDPR/retention erasure' },
    });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.body.artifact.shredded, true);

    const afterShred = await httpRequest(baseUrl, 'POST', `/api/vault/${id}/decrypt`, {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { reason: 'Should fail 410' },
    });
    assert.equal(afterShred.status, 410);
    assert.equal(afterShred.body.code, 'ARTIFACT_SHREDDED');
  });

  it('27. Hardened Protocol-First SSRF Defense blocks all bypass vectors', () => {
    const cases = [
      ['file:///etc/passwd', 'SSRF_PROTOCOL_BLOCKED'],
      ['gopher://127.0.0.1:6379/_INFO', 'SSRF_PROTOCOL_BLOCKED'],
      ['http://user:pass@example.com/hook', 'SSRF_CREDENTIALS_BLOCKED'],
      ['http://2130706433/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
      ['http://0x7f000001/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
      ['http://0177.0.0.1/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
      ['http://169.254.169.254/latest/meta-data/', 'SSRF_METADATA_BLOCKED'],
      ['http://[::ffff:169.254.169.254]/latest/meta-data/', 'SSRF_METADATA_BLOCKED'],
      ['http://[::ffff:127.0.0.1]/hook', 'SSRF_PRIVATE_IP_BLOCKED'],
      ['http://10.0.0.5/hook', 'SSRF_PRIVATE_IP_BLOCKED'],
      ['http://localhost:8080/hook', 'SSRF_LOOPBACK_BLOCKED'],
      ['http://service.internal/hook', 'SSRF_INTERNAL_HOST_BLOCKED'],
    ];
    for (const [url, expectedCode] of cases) {
      const check = validateOutboundUrl(url);
      assert.equal(check.ok, false, `Expected SSRF block for ${url}`);
      assert.equal(check.code, expectedCode, `Unexpected code for ${url}: ${check.code}`);
    }
    assert.equal(validateOutboundUrl('https://erp.example.com/webhooks/taxforge').ok, true);
  });

  it('28. Live Local HMAC-SHA256 Webhook Delivery, Dual-Secret Rotation, Middleware & Replay', async () => {
    const received = [];
    const sinkServer = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        received.push({ headers: req.headers, rawBody: Buffer.concat(chunks).toString('utf8') });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"ok":true}');
      });
    });
    await new Promise((resolve) => sinkServer.listen(0, '127.0.0.1', resolve));
    const sinkUrl = `http://127.0.0.1:${sinkServer.address().port}/hook`;

    try {
      const reg = await httpRequest(baseUrl, 'POST', '/api/webhooks', {
        headers: { 'X-API-Key': ADMIN_KEY },
        body: { url: sinkUrl, events: ['*'], allowLoopback: true },
      });
      assert.equal(reg.status, 201);
      const whId = reg.body.webhook.id;
      const secretV1 = reg.body.webhook.secret;

      const testDel = await httpRequest(baseUrl, 'POST', `/api/webhooks/${whId}/test`, {
        headers: { 'X-API-Key': ADMIN_KEY },
        body: {},
      });
      assert.equal(testDel.status, 200);
      assert.equal(testDel.body.delivery.status, 'DELIVERED');
      assert.equal(received.length, 1);

      // Verify with Express webhook middleware using secretV1
      let mwPassed = false;
      const mw1 = taxForgeWebhookMiddleware({ secret: secretV1 });
      mw1(
        { headers: received[0].headers, rawBody: received[0].rawBody },
        { setHeader() {}, end() {} },
        () => {
          mwPassed = true;
        }
      );
      assert.equal(mwPassed, true);

      // Rotate secret -> replay -> BOTH secretV1 (v1_prev) and secretV2 (v1) verify!
      const rot = await httpRequest(baseUrl, 'POST', `/api/webhooks/${whId}/rotate-secret`, {
        headers: { 'X-API-Key': ADMIN_KEY },
        body: {},
      });
      assert.equal(rot.status, 200);
      const secretV2 = rot.body.secret;

      const rep = await httpRequest(baseUrl, 'POST', `/api/webhooks/deliveries/${testDel.body.delivery.id}/replay`, {
        headers: { 'X-API-Key': ADMIN_KEY },
        body: {},
      });
      assert.equal(rep.status, 200);
      assert.equal(received.length, 2);

      let oldPassed = false;
      let newPassed = false;
      taxForgeWebhookMiddleware({ secret: secretV1 })(
        { headers: received[1].headers, rawBody: received[1].rawBody },
        { setHeader() {}, end() {} },
        () => {
          oldPassed = true;
        }
      );
      taxForgeWebhookMiddleware({ secret: secretV2 })(
        { headers: received[1].headers, rawBody: received[1].rawBody },
        { setHeader() {}, end() {} },
        () => {
          newPassed = true;
        }
      );
      assert.equal(oldPassed, true);
      assert.equal(newPassed, true);
    } finally {
      await new Promise((resolve) => sinkServer.close(resolve));
    }
  });

  it('29. Live Server-Sent Events (/api/events) real-time broadcast', async () => {
    const events = [];
    await new Promise((resolve, reject) => {
      const req = http.get(`${baseUrl}/api/events`, { headers: { 'X-API-Key': ADMIN_KEY } }, (res) => {
        assert.equal(res.statusCode, 200);
        res.setEncoding('utf8');
        res.on('data', (chunk) => {
          events.push(chunk);
          if (events.join('').includes('event: radar.swept')) {
            req.destroy();
            resolve();
          }
        });
        httpRequest(baseUrl, 'POST', '/api/radar/sweep', {
          headers: { 'X-API-Key': ADMIN_KEY },
          body: {},
        }).catch(reject);
      });
      req.on('error', (err) => {
        if (err.code !== 'ECONNRESET') reject(err);
      });
    });
    assert.match(events.join(''), /event: connected/);
    assert.match(events.join(''), /event: radar\.swept/);
  });

  it('30. Prototype Pollution Blocking, Audit Secret Scrubbing & SHA-256 Hash-Chain Verification', async () => {
    const poll = await httpRequest(baseUrl, 'POST', '/api/taxid/validate', {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: '{"type":"US_EIN","value":"84-2910452","__proto__":{"polluted":true}}',
    });
    assert.equal(poll.status, 400);
    assert.equal(poll.body.code, 'PROTOTYPE_POLLUTION_BLOCKED');

    // Provision API key and verify audit log scrubs key value!
    const createdKey = await httpRequest(baseUrl, 'POST', '/api/api-keys', {
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { name: 'Stripe Billing Sync', role: 'auditor' },
    });
    assert.equal(createdKey.status, 201);
    const rawKey = createdKey.body.apiKey.key;
    assert.ok(rawKey.startsWith('tf_aud_'));

    const auditResp = await httpRequest(baseUrl, 'GET', '/api/audit', { headers: { 'X-API-Key': ADMIN_KEY } });
    const auditJson = JSON.stringify(auditResp.body);
    assert.equal(auditJson.includes(rawKey), false);

    const verify = await httpRequest(baseUrl, 'GET', '/api/audit/verify', { headers: { 'X-API-Key': ADMIN_KEY } });
    assert.equal(verify.status, 200);
    assert.equal(verify.body.valid, true);
    assert.equal(verifyAuditChain(instance.state).valid, true);
  });

  it('31. Raw Wire-Byte UTF-8 BOM (0xEF 0xBB 0xBF) & Formula-Injection Neutralized CSVs', async () => {
    // Inject a formula-injection customer name + XSS attempt
    await httpRequest(baseUrl, 'POST', '/api/transactions', {
      headers: { 'X-API-Key': CTL_KEY },
      body: {
        externalInvoiceId: 'INV-FORMULA-TEST',
        customerId: 'cust_formula',
        customerName: '=CMD("calc")<script>alert(1)</script>',
        buyerCountry: 'US',
        buyerState: 'OR',
        buyerType: 'B2B',
        periodKey: '2026-Q4',
        amountCents: 10000,
      },
    });

    const nexusCsv = await httpRequest(baseUrl, 'GET', '/api/exports/nexus.csv', {
      headers: { 'X-API-Key': ADMIN_KEY },
      raw: true,
    });
    assert.equal(nexusCsv.status, 200);
    assert.equal(nexusCsv.buffer[0], 0xef);
    assert.equal(nexusCsv.buffer[1], 0xbb);
    assert.equal(nexusCsv.buffer[2], 0xbf);

    const txCsv = await httpRequest(baseUrl, 'GET', '/api/exports/transactions.csv', {
      headers: { 'X-API-Key': ADMIN_KEY },
      raw: true,
    });
    assert.equal(txCsv.status, 200);
    assert.equal(txCsv.buffer[0], 0xef);
    assert.equal(txCsv.buffer[1], 0xbb);
    assert.equal(txCsv.buffer[2], 0xbf);
    assert.match(txCsv.text, /'=CMD/);
  });

  it('32. XSS-Safe Printable A4 CPA Tax Audit Pack HTML escapes malicious payloads', async () => {
    const htmlRes = await httpRequest(baseUrl, 'GET', '/api/exports/audit-pack.html', {
      headers: { 'X-API-Key': ADMIN_KEY },
      raw: true,
    });
    assert.equal(htmlRes.status, 200);
    assert.equal(htmlRes.text.includes('<script>alert(1)</script>'), false);
    assert.match(htmlRes.text, /TaxForge/);
    assert.match(htmlRes.text, /US-NY/);
  });

  it('33. Official SDK Client & Express requireTaxComplianceGate (HTTP 451 vs next()) Middleware', async () => {
    const client = new TaxForgeClient({ baseUrl, apiKey: ADMIN_KEY });
    const health = await client.getHealth();
    assert.equal(health.status, 'ok');

    // Global gate is currently ALLOW (due to NY waiver from test 21) -> middleware calls next()
    let nextCalled = false;
    const mwAllow = requireTaxComplianceGate({ client });
    await mwAllow({}, { setHeader() {}, end() {} }, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);

    // Create an overdue return on US-DE to force BLOCK and verify HTTP 451!
    await httpRequest(baseUrl, 'POST', '/api/returns', {
      headers: { 'X-API-Key': CTL_KEY },
      body: {
        jurisdictionCode: 'US-MA',
        periodKey: '2026-Q2',
        dueDate: new Date(Date.now() - 10 * 86400 * 1000).toISOString(),
        notes: 'Overdue MA return for 451 middleware test',
      },
    });

    let capturedStatus = 0;
    let capturedBody = '';
    const mwBlock = requireTaxComplianceGate({ client, getJurisdictionCode: () => 'US-MA' });
    await mwBlock(
      {},
      {
        set statusCode(code) {
          capturedStatus = code;
        },
        setHeader() {},
        end(b) {
          capturedBody = b;
        },
      },
      () => {
        throw new Error('Should not call next() when blocked');
      }
    );
    assert.equal(capturedStatus, 451);
    assert.equal(JSON.parse(capturedBody).code, 'UNAVAILABLE_FOR_LEGAL_REASONS');
  });

  it('34. Official Async CLI (bin/taxforge.js): validate-id, calc-tax, status, nexus-check, tax-gate (0/2), verify-cert', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'taxforge.js');

    const idOk = await execFileAsync(process.execPath, [cliPath, 'validate-id', '--type', 'AU_ABN', '--value', '51824753556']);
    assert.equal(JSON.parse(idOk.stdout).valid, true);

    await assert.rejects(
      () => execFileAsync(process.execPath, [cliPath, 'validate-id', '--type', 'AU_ABN', '--value', '51824753557']),
      (err) => err.code === 2
    );

    const calc = await execFileAsync(process.execPath, [
      cliPath,
      'calc-tax',
      '--country',
      'US',
      '--state',
      'TX',
      '--amountCents',
      '100000',
    ]);
    assert.equal(JSON.parse(calc.stdout).expectedTaxCents, 6600);

    const status = await execFileAsync(process.execPath, [cliPath, 'status', '--url', baseUrl, '--key', ADMIN_KEY]);
    assert.equal(JSON.parse(status.stdout).service, 'taxforge');

    // tax-gate for clean US-TX exits 0
    const gateAllow = await execFileAsync(process.execPath, [
      cliPath,
      'tax-gate',
      '--jurisdiction',
      'US-TX',
      '--url',
      baseUrl,
      '--key',
      ADMIN_KEY,
    ]);
    assert.equal(JSON.parse(gateAllow.stdout).decision, 'ALLOW');

    // tax-gate for overdue US-MA exits 2
    await assert.rejects(
      () =>
        execFileAsync(process.execPath, [
          cliPath,
          'tax-gate',
          '--jurisdiction',
          'US-MA',
          '--url',
          baseUrl,
          '--key',
          ADMIN_KEY,
        ]),
      (err) => err.code === 2
    );

    // verify-cert offline via CLI
    const firstCertId = instance.state.certificates[0].certId;
    const certRes = await execFileAsync(process.execPath, [
      cliPath,
      'verify-cert',
      '--id',
      firstCertId,
      '--url',
      baseUrl,
      '--key',
      ADMIN_KEY,
    ]);
    assert.equal(JSON.parse(certRes.stdout).valid, true);
  });

  it('35. Strict CSP Headers & Zero-Inline HTML/JS Hygiene (zero innerHTML, inline style, inline scripts, on* handlers)', async () => {
    const indexRes = await httpRequest(baseUrl, 'GET', '/', { raw: true });
    assert.equal(indexRes.status, 200);
    assert.match(indexRes.headers['content-security-policy'], /script-src 'self'/);
    assert.match(indexRes.headers['content-security-policy'], /style-src 'self'/);
    assert.equal(indexRes.headers['x-frame-options'], 'DENY');
    assert.equal(indexRes.headers['x-content-type-options'], 'nosniff');

    const publicFiles = ['index.html', 'portal.html', 'app.js', 'portal.js', 'widget.js'];
    for (const file of publicFiles) {
      const text = fs.readFileSync(path.join(__dirname, '..', 'public', file), 'utf8');
      if (file.endsWith('.html')) {
        assert.equal(/\son[a-z]+\s*=/i.test(text), false, `Inline handler found in ${file}`);
        assert.equal(/\sstyle\s*=/i.test(text), false, `Inline style found in ${file}`);
        assert.equal(/<script(?![^>]*\bsrc=)/i.test(text), false, `Inline script block found in ${file}`);
      } else {
        assert.equal(/\.innerHTML\s*=/.test(text), false, `innerHTML assignment found in ${file}`);
        assert.equal(/insertAdjacentHTML/.test(text), false, `insertAdjacentHTML found in ${file}`);
      }
    }
  });

  it('36. 100% UI-to-API Route Parity check across public/app.js, public/portal.js & public/widget.js', () => {
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js'];
    const apiPaths = new Set();
    for (const f of uiFiles) {
      const content = fs.readFileSync(path.join(__dirname, '..', 'public', f), 'utf8');
      const matches = content.matchAll(/['"`](\/api\/[a-zA-Z0-9/_-]+|\/\.well-known\/jwks\.json)/g);
      for (const m of matches) {
        apiPaths.add(m[1]);
      }
    }
    assert.ok(apiPaths.size >= 18, `Expected >=18 UI API routes, found ${apiPaths.size}`);
    for (const p of apiPaths) {
      const staticPrefix = p.split('/').slice(0, 3).join('/');
      assert.ok(
        serverSrc.includes(p) || serverSrc.includes(staticPrefix),
        `UI calls route ${p} which is missing from src/server.js`
      );
    }
  });

  it('37. Static Asset Serving (/portal, /styles.css, /app.js, /portal.js, /widget.js)', async () => {
    for (const asset of ['/portal', '/styles.css', '/app.js', '/portal.js', '/widget.js']) {
      const res = await httpRequest(baseUrl, 'GET', asset, { raw: true });
      assert.equal(res.status, 200, `Failed serving ${asset}`);
      assert.ok(res.buffer.length > 100);
    }
  });

  it('38. AtomicStore Disk Persistence survives full server restart with intact SHA-256 audit chain', async () => {
    assert.ok(fs.existsSync(storagePath));
    const restarted = createTaxForgeServer({ storagePath });
    try {
      assert.equal(restarted.state.transactions.length, instance.state.transactions.length);
      assert.equal(restarted.state.certificates.length, instance.state.certificates.length);
      assert.equal(verifyAuditChain(restarted.state).valid, true);
    } finally {
      await restarted.close();
    }
  });
});
