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
const { verifyAuditChain } = require('../src/security');
const {
  COIForgeClient,
  verifyCoiComplianceCert,
  verifyPaymentGateCert,
  verifyWaiverCert,
  verifyRadarCert,
  verifyWebhookSignature,
  requireVendorCoiCompliant,
  coiForgeWebhookMiddleware,
} = require('../sdk/index');

const ADMIN_KEY = 'ci_adm_demo_master_key_0001';
const RISK_KEY = 'ci_rsk_demo_manager_key_0002';
const PROC_KEY = 'ci_prc_demo_buyer_key_0003';
const AP_KEY = 'ci_apf_demo_finance_key_0004';
const AUD_KEY = 'ci_aud_demo_auditor_key_0005';
const EU_OBS_KEY = 'ci_obs_demo_eu_only_key_0006';

function futureDate(days) {
  return new Date(Date.now() + days * 86400 * 1000).toISOString().slice(0, 10);
}

describe('COIForge — 44-Test Enterprise Commercial Verification Suite', () => {
  let server;
  let baseUrl;
  let tmpDir;
  let dataFile;
  let webhookSink;
  let webhookSinkUrl;
  const receivedWebhooks = [];

  async function req(method, reqPath, { key = ADMIN_KEY, token = null, body = undefined } = {}) {
    const headers = {};
    if (token) headers.Authorization = `Bearer ${token}`;
    else if (key) headers.Authorization = `Bearer ${key}`;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(`${baseUrl}${reqPath}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const buf = Buffer.from(await res.arrayBuffer());
    const text = buf.toString('utf8');
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
    return { status: res.status, headers: res.headers, buf, text, json };
  }

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'coiforge-test-'));
    dataFile = path.join(tmpDir, 'coiforge-state.json');

    webhookSink = http.createServer((sReq, sRes) => {
      const chunks = [];
      sReq.on('data', (c) => chunks.push(c));
      sReq.on('end', () => {
        const rawBody = Buffer.concat(chunks).toString('utf8');
        receivedWebhooks.push({
          headers: sReq.headers,
          rawBody,
          json: JSON.parse(rawBody),
        });
        sRes.writeHead(200, { 'Content-Type': 'application/json' });
        sRes.end(JSON.stringify({ ok: true }));
      });
    });
    await new Promise((resolve) => webhookSink.listen(0, '127.0.0.1', resolve));
    webhookSinkUrl = `http://127.0.0.1:${webhookSink.address().port}/hook`;

    server = createServer({ dataFile, allowLocalhostWebhooks: true });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;
  });

  after(async () => {
    if (server) await server.shutdown();
    if (webhookSink) await new Promise((resolve) => webhookSink.close(resolve));
    if (tmpDir && fs.existsSync(tmpDir)) fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('01. Health endpoint, Ed25519 JWKS discovery & strict CSP security headers', async () => {
    const h = await req('GET', '/health', { key: null });
    assert.equal(h.status, 200);
    assert.equal(h.json.product, 'COIForge');
    assert.match(h.headers.get('content-security-policy'), /script-src 'self'/);
    assert.match(h.headers.get('content-security-policy'), /style-src 'self'/);
    assert.equal(h.headers.get('x-frame-options'), 'DENY');

    const jwks = await req('GET', '/.well-known/coiforge-keys.json', { key: null });
    assert.equal(jwks.status, 200);
    assert.equal(jwks.json.keys.length, 1);
    assert.equal(jwks.json.keys[0].crv, 'Ed25519');
  });

  it('02. Seeded multi-entity portfolio summary & exact integer-cent uninsured exposure', async () => {
    const res = await req('GET', '/api/portfolio/summary');
    assert.equal(res.status, 200);
    assert.equal(res.json.vendorCount, 4);
    assert.equal(res.json.compliantCount, 1);
    assert.equal(res.json.expiringSoonCount, 1);
    assert.equal(res.json.nonCompliantCount, 1);
    assert.equal(res.json.expiredLapsedCount, 1);
    assert.ok(Number.isSafeInteger(res.json.totalUninsuredExposureCents));
    assert.ok(res.json.totalUninsuredExposureCents > 0);
  });

  it('03. Umbrella Tower Stacking math (CGL $1M/$2M + Umbrella $5M/$5M cures $2M/$4M tier)', async () => {
    const res = await req('GET', '/api/vendors/vnd_cloudscale/compliance');
    assert.equal(res.status, 200);
    const c = res.json.compliance;
    assert.equal(c.status, 'COMPLIANT');
    assert.equal(c.verifiedSeal, true);
    assert.equal(c.uninsuredExposureCents, 0);
    const cgl = c.lineEvaluations.find((l) => l.line === 'CGL');
    assert.equal(cgl.directPerOccurrenceCents, 100000000);
    assert.equal(cgl.umbrellaStackPerOccurrenceCents, 500000000);
    assert.equal(cgl.effectivePerOccurrenceCents, 600000000);
    assert.equal(cgl.effectiveAggregateCents, 700000000);
    assert.equal(cgl.shortfallCents, 0);
  });

  it('04. Non-stackable Cyber/Tech E&O guard (Umbrella cannot cure Cyber shortfall)', async () => {
    const vRes = await req('POST', '/api/vendors', {
      body: {
        id: 'vnd_cyber_short',
        entityId: 'ent_us_hq',
        name: 'CyberShort Labs LLC',
        templateId: 'tpl_saas_tier1',
        contractStartDate: '2025-01-01',
        annualSpendCents: 10000000,
      },
    });
    assert.equal(vRes.status, 201);

    const cRes = await req('POST', '/api/cois', {
      body: {
        vendorId: 'vnd_cyber_short',
        certificateNumber: 'ACORD-CS-01',
        certificateHolderName: 'Apex Cloud Systems Inc.',
        policies: [
          {
            line: 'CGL',
            policyNumber: 'CS-CGL-1',
            carrierNaic: '20281',
            effectiveDate: '2026-01-01',
            expirationDate: futureDate(300),
            perOccurrenceCents: 100000000,
            aggregateCents: 200000000,
            endorsements: ['CG_20_10', 'CG_20_01', 'CG_24_04', 'NOC_30'],
          },
          {
            line: 'UMBRELLA',
            policyNumber: 'CS-UMB-1',
            carrierNaic: '20281',
            effectiveDate: '2026-01-01',
            expirationDate: futureDate(300),
            perOccurrenceCents: 1000000000,
            aggregateCents: 1000000000,
            underlyingLines: ['CGL', 'CYBER'],
          },
          {
            line: 'CYBER',
            policyNumber: 'CS-CYB-1',
            carrierNaic: '29874',
            coverageType: 'CLAIMS_MADE',
            effectiveDate: '2026-01-01',
            expirationDate: futureDate(300),
            retroactiveDate: '2024-01-01',
            perOccurrenceCents: 200000000, // $2M vs $5M required
            aggregateCents: 200000000,
          },
          {
            line: 'TECH_EO',
            policyNumber: 'CS-EO-1',
            carrierNaic: '37540',
            coverageType: 'CLAIMS_MADE',
            effectiveDate: '2026-01-01',
            expirationDate: futureDate(300),
            retroactiveDate: '2024-01-01',
            perOccurrenceCents: 500000000,
            aggregateCents: 500000000,
          },
        ],
      },
    });
    assert.equal(cRes.status, 201);
    const cyb = cRes.json.evaluation.lineEvaluations.find((l) => l.line === 'CYBER');
    assert.equal(cyb.umbrellaStackPerOccurrenceCents, 0);
    assert.equal(cyb.shortfallCents, 300000000);
    assert.ok(cRes.json.evaluation.findings.some((f) => f.code === 'LIMIT_OCCURRENCE_GAP:CYBER'));
  });

  it('05. Multi-deficiency detection on BuildRight (CGL gap, excess deductible, B- carrier, missing CG_20_37)', async () => {
    const res = await req('GET', '/api/vendors/vnd_buildright/compliance');
    assert.equal(res.status, 200);
    const codes = res.json.compliance.findings.map((f) => f.code);
    assert.equal(res.json.compliance.status, 'NON_COMPLIANT');
    assert.ok(codes.includes('LIMIT_OCCURRENCE_GAP:CGL'));
    assert.ok(codes.includes('LIMIT_AGGREGATE_GAP:CGL'));
    assert.ok(codes.includes('DEDUCTIBLE_EXCEEDS_MAX:CGL'));
    assert.ok(codes.includes('CARRIER_RATING_BELOW_FLOOR:AUTO'));
    assert.ok(codes.includes('MISSING_ENDORSEMENT:CG_20_37'));
  });

  it('06. Expiring-soon 15-day renewal cliff classification on SwiftFreight', async () => {
    const res = await req('GET', '/api/vendors/vnd_swiftfreight/compliance');
    assert.equal(res.status, 200);
    assert.equal(res.json.compliance.status, 'EXPIRING_SOON');
    assert.equal(res.json.compliance.blockingFindingsCount, 0);
    assert.ok(res.json.compliance.findings.some((f) => f.code === 'POLICY_EXPIRING_15D:AUTO'));
  });

  it('07. Expired/lapsed policy & Claims-Made retroactive date gap detection on NordicDev', async () => {
    const res = await req('GET', '/api/vendors/vnd_eurodev/compliance');
    assert.equal(res.status, 200);
    assert.equal(res.json.compliance.status, 'EXPIRED_LAPSED');
    const codes = res.json.compliance.findings.map((f) => f.code);
    assert.ok(codes.includes('POLICY_EXPIRED:CYBER'));
    assert.ok(codes.includes('RETROACTIVE_DATE_GAP:CYBER'));
  });

  it('08. Exact Certificate Holder Name normalization & mismatch guard', async () => {
    const v = await req('POST', '/api/vendors', {
      body: {
        id: 'vnd_holder_test',
        entityId: 'ent_us_hq',
        name: 'HolderCheck Advisors LLC',
        templateId: 'tpl_advisor_tier4',
        contractStartDate: '2025-01-01',
      },
    });
    assert.equal(v.status, 201);
    const bad = await req('POST', '/api/cois', {
      body: {
        vendorId: 'vnd_holder_test',
        certificateHolderName: 'Wrong Subsidiary Corp.',
        policies: [
          {
            line: 'CGL',
            policyNumber: 'HC-1',
            carrierNaic: '20281',
            effectiveDate: '2026-01-01',
            expirationDate: futureDate(300),
            perOccurrenceCents: 100000000,
            aggregateCents: 200000000,
            endorsements: ['CG_20_10', 'NOC_30'],
          },
          {
            line: 'TECH_EO',
            policyNumber: 'HC-2',
            carrierNaic: '20281',
            coverageType: 'CLAIMS_MADE',
            retroactiveDate: '2024-01-01',
            effectiveDate: '2026-01-01',
            expirationDate: futureDate(300),
            perOccurrenceCents: 100000000,
            aggregateCents: 200000000,
          },
        ],
      },
    });
    assert.equal(bad.status, 201);
    assert.ok(bad.json.evaluation.findings.some((f) => f.code === 'CERT_HOLDER_MISMATCH'));
  });

  it('09. Non-admitted / Surplus Lines carrier rejection when requireAdmittedCarrier=true', async () => {
    const res = await req('POST', '/api/cois', {
      body: {
        vendorId: 'vnd_buildright',
        certificateHolderName: 'Apex Cloud Systems Inc.',
        policies: [
          {
            line: 'CGL',
            policyNumber: 'SUR-CGL-1',
            carrierNaic: '99902', // Non-admitted & NR
            effectiveDate: '2026-01-01',
            expirationDate: futureDate(300),
            perOccurrenceCents: 200000000,
            aggregateCents: 400000000,
            endorsements: ['CG_20_10', 'CG_20_37', 'CG_20_01', 'CG_24_04', 'WC_00_03_13', 'NOC_30'],
          },
        ],
      },
    });
    assert.equal(res.status, 201);
    const codes = res.json.evaluation.findings.map((f) => f.code);
    assert.ok(codes.includes('CARRIER_UNRATED:CGL'));
    assert.ok(codes.includes('CARRIER_NON_ADMITTED:CGL'));
  });

  it('10. Statutory Workers Compensation requirement guard (STATUTORY_WC_MISSING)', async () => {
    const res = await req('POST', '/api/cois', {
      body: {
        vendorId: 'vnd_buildright',
        certificateHolderName: 'Apex Cloud Systems Inc.',
        policies: [
          {
            line: 'WC',
            policyNumber: 'NOSTAT-WC-1',
            carrierNaic: '19682',
            effectiveDate: '2026-01-01',
            expirationDate: futureDate(300),
            perOccurrenceCents: 100000000,
            aggregateCents: 100000000,
            statutory: false,
          },
        ],
      },
    });
    assert.equal(res.status, 201);
    assert.ok(res.json.evaluation.findings.some((f) => f.code === 'STATUTORY_WC_MISSING:WC'));
  });

  it('11. Unknown NAIC carrier triggers CARRIER_UNRATED finding', async () => {
    const res = await req('POST', '/api/cois', {
      body: {
        vendorId: 'vnd_holder_test',
        certificateHolderName: 'Apex Cloud Systems Inc.',
        policies: [
          {
            line: 'CGL',
            policyNumber: 'UNK-1',
            carrierNaic: '88888',
            effectiveDate: '2026-01-01',
            expirationDate: futureDate(300),
            perOccurrenceCents: 100000000,
            aggregateCents: 200000000,
            endorsements: ['CG_20_10', 'NOC_30'],
          },
        ],
      },
    });
    assert.equal(res.status, 201);
    assert.ok(res.json.evaluation.findings.some((f) => f.code === 'CARRIER_UNRATED:CGL'));
  });

  it('12. Custom NAIC carrier upsert & invalid NAIC/AM Best rating validation', async () => {
    const badNaic = await req('POST', '/api/carriers', {
      body: { naic: '123', name: 'Bad NAIC', amBestRating: 'A+' },
    });
    assert.equal(badNaic.status, 422);
    assert.equal(badNaic.json.code, 'INVALID_NAIC_CODE');

    const badRating = await req('POST', '/api/carriers', {
      body: { naic: '55123', name: 'Bad Rating', amBestRating: 'ZZZ' },
    });
    assert.equal(badRating.status, 422);
    assert.equal(badRating.json.code, 'INVALID_AM_BEST_RATING');

    const ok = await req('POST', '/api/carriers', {
      body: { naic: '55123', name: 'Sentinel Specialty Insurance Co.', amBestRating: 'A+', admitted: true },
    });
    assert.equal(ok.status, 201);
    assert.equal(ok.json.carrier.rank, 15);
  });

  it('13. Zero-eval static requirement template linter blocks invalid limits & unsafe expressions', async () => {
    const lint = await req('POST', '/api/templates/lint', {
      body: {
        name: 'Broken Tier',
        minAmBestRating: 'NR',
        requiredLines: [{ line: 'CGL', minPerOccurrenceCents: 500000000, minAggregateCents: 100000000 }],
        requiredEndorsements: ['BAD_ISO_CODE'],
      },
    });
    assert.equal(lint.status, 200);
    assert.equal(lint.json.valid, false);
    const errCodes = lint.json.errors.map((e) => e.code);
    assert.ok(errCodes.includes('INVALID_AM_BEST_FLOOR'));
    assert.ok(errCodes.includes('AGGREGATE_BELOW_OCCURRENCE'));
    assert.ok(errCodes.includes('UNKNOWN_ISO_ENDORSEMENT'));

    const blocked = await req('POST', '/api/templates', {
      body: {
        name: 'Eval Attempt',
        description: 'eval(process.exit(1))',
        minAmBestRating: 'A-',
        requiredLines: [{ line: 'CGL', minPerOccurrenceCents: 100000000, minAggregateCents: 200000000 }],
      },
    });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.json.code, 'TEMPLATE_LINT_BLOCKED');
  });

  it('14. Valid requirement template creation stamps canonical templateSha256', async () => {
    const res = await req('POST', '/api/templates', {
      body: {
        id: 'tpl_fintech_crime',
        name: 'Fintech Crime & Cyber Tier',
        riskTier: 'TIER_1_FINTECH',
        minAmBestRating: 'A',
        requiredLines: [
          { line: 'CYBER', minPerOccurrenceCents: 500000000, minAggregateCents: 500000000, maxDeductibleCents: 5000000 },
          { line: 'CRIME', minPerOccurrenceCents: 200000000, minAggregateCents: 200000000, maxDeductibleCents: 2500000 },
        ],
        requiredEndorsements: ['NOC_30'],
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.template.templateSha256.length, 64);
  });

  it('15. ACORD 25 ingestion guards: invalid dates (422), duplicate policy numbers (409), empty policies (422)', async () => {
    const empty = await req('POST', '/api/cois', {
      body: { vendorId: 'vnd_holder_test', policies: [] },
    });
    assert.equal(empty.status, 422);
    assert.equal(empty.json.code, 'EMPTY_POLICIES');

    const badDates = await req('POST', '/api/cois', {
      body: {
        vendorId: 'vnd_holder_test',
        policies: [
          {
            line: 'CGL',
            policyNumber: 'BD-1',
            carrierNaic: '20281',
            effectiveDate: '2026-06-01',
            expirationDate: '2026-01-01',
            perOccurrenceCents: 100000000,
            aggregateCents: 200000000,
          },
        ],
      },
    });
    assert.equal(badDates.status, 422);
    assert.equal(badDates.json.code, 'INVALID_POLICY_DATES');

    const dup = await req('POST', '/api/cois', {
      body: {
        vendorId: 'vnd_holder_test',
        policies: [
          {
            line: 'CGL',
            policyNumber: 'DUP-999',
            carrierNaic: '20281',
            effectiveDate: '2026-01-01',
            expirationDate: futureDate(300),
            perOccurrenceCents: 100000000,
            aggregateCents: 200000000,
          },
          {
            line: 'CGL',
            policyNumber: 'DUP-999',
            carrierNaic: '20281',
            effectiveDate: '2026-01-01',
            expirationDate: futureDate(300),
            perOccurrenceCents: 100000000,
            aggregateCents: 200000000,
          },
        ],
      },
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'DUPLICATE_POLICY_NUMBER');
  });

  let sealedCoiId;
  let sealedCivr1Token;

  it('16. Dual-Control SoD on COI verification blocks self-approval (409 SELF_APPROVAL_FORBIDDEN)', async () => {
    const clean = await req('POST', '/api/cois', {
      key: ADMIN_KEY,
      body: {
        vendorId: 'vnd_holder_test',
        certificateNumber: 'ACORD-CLEAN-100',
        certificateHolderName: 'Apex Cloud Systems Inc.',
        policies: [
          {
            line: 'CGL',
            policyNumber: 'CLN-CGL-1',
            carrierNaic: '55123',
            effectiveDate: '2026-01-01',
            expirationDate: futureDate(300),
            perOccurrenceCents: 100000000,
            aggregateCents: 200000000,
            deductibleCents: 1000000,
            endorsements: ['CG_20_10', 'NOC_30'],
          },
          {
            line: 'TECH_EO',
            policyNumber: 'CLN-EO-1',
            carrierNaic: '55123',
            coverageType: 'CLAIMS_MADE',
            retroactiveDate: '2024-01-01',
            effectiveDate: '2026-01-01',
            expirationDate: futureDate(300),
            perOccurrenceCents: 100000000,
            aggregateCents: 200000000,
            deductibleCents: 1000000,
            endorsements: ['NOC_30'],
          },
        ],
      },
    });
    assert.equal(clean.status, 201);
    assert.equal(clean.json.evaluation.status, 'COMPLIANT');
    sealedCoiId = clean.json.coi.id;

    // Same actor (Master Risk Admin) attempts to self-verify
    const selfVerify = await req('POST', `/api/cois/${sealedCoiId}/verify`, { key: ADMIN_KEY, body: {} });
    assert.equal(selfVerify.status, 409);
    assert.equal(selfVerify.json.code, 'SELF_APPROVAL_FORBIDDEN');
  });

  it('17. COI verification blocks sealing when critical unwaived gaps exist (409 COI_GAPS_UNRESOLVED)', async () => {
    const res = await req('POST', '/api/cois/coi_buildright_v1/verify', { key: RISK_KEY, body: {} });
    assert.equal(res.status, 409);
    assert.equal(res.json.code, 'COI_GAPS_UNRESOLVED');
  });

  it('18. Distinct Risk Manager verifies & seals COI issuing offline-verifiable Ed25519 CIVR1 certificate', async () => {
    const res = await req('POST', `/api/cois/${sealedCoiId}/verify`, { key: RISK_KEY, body: {} });
    assert.equal(res.status, 200);
    assert.equal(res.json.coi.verificationStatus, 'VERIFIED');
    sealedCivr1Token = res.json.cert.token;
    assert.ok(sealedCivr1Token.startsWith('CIVR1.'));

    const jwks = (await req('GET', '/.well-known/coiforge-keys.json', { key: null })).json;
    const verified = verifyCoiComplianceCert(sealedCivr1Token, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.coiId, sealedCoiId);
  });

  it('19. AP Payment Release Gate ALLOWED for compliant vendor issuing offline-verifiable CIGT1 cert', async () => {
    const res = await req('POST', '/api/gate/payment-check', {
      key: AP_KEY,
      body: {
        vendorId: 'vnd_cloudscale',
        invoiceId: 'INV-CS-9001',
        amountCents: 4000000,
        requireVerifiedSeal: true,
      },
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.allowed, true);
    assert.ok(res.json.cert.token.startsWith('CIGT1.'));

    const jwks = (await req('GET', '/.well-known/coiforge-keys.json', { key: null })).json;
    const check = verifyPaymentGateCert(res.json.cert.token, jwks);
    assert.equal(check.valid, true);
    assert.equal(check.payload.invoiceId, 'INV-CS-9001');
  });

  it('20. AP Payment Release Gate BLOCKED with HTTP 451 for non-compliant & unsealed vendors', async () => {
    const lapsed = await req('POST', '/api/gate/payment-check', {
      key: ADMIN_KEY,
      body: { vendorId: 'vnd_eurodev', invoiceId: 'INV-ND-1', amountCents: 1500000 },
    });
    assert.equal(lapsed.status, 451);
    assert.equal(lapsed.json.code, 'COI_PAYMENT_GATE_BLOCKED');

    // SwiftFreight is EXPIRING_SOON but NOT sealed with CIVR1 -> blocked when requireVerifiedSeal=true
    const unsealed = await req('POST', '/api/gate/payment-check', {
      key: AP_KEY,
      body: { vendorId: 'vnd_swiftfreight', requireVerifiedSeal: true },
    });
    assert.equal(unsealed.status, 451);
    assert.ok(unsealed.json.details.blockers.some((b) => b.code === 'UNVERIFIED_COI_SEAL'));
  });

  it('21. Manual Vendor AP Hold blocks AP payment with HTTP 451 VENDOR_AP_HOLD', async () => {
    const hold = await req('POST', '/api/vendors/vnd_cloudscale/ap-hold', {
      key: AP_KEY,
      body: { apHold: true, reason: 'Pending audit review' },
    });
    assert.equal(hold.status, 200);

    const blocked = await req('POST', '/api/gate/payment-check', {
      key: AP_KEY,
      body: { vendorId: 'vnd_cloudscale' },
    });
    assert.equal(blocked.status, 451);
    assert.ok(blocked.json.details.blockers.some((b) => b.code === 'VENDOR_AP_HOLD'));

    // Release hold
    const release = await req('POST', '/api/vendors/vnd_cloudscale/ap-hold', {
      key: AP_KEY,
      body: { apHold: false },
    });
    assert.equal(release.status, 200);
  });

  it('22. Global AP Compliance Freeze blocks all gates with HTTP 423 and lifts cleanly', async () => {
    const on = await req('POST', '/api/governance/ap-freeze', {
      key: RISK_KEY,
      body: { freeze: true, reason: 'Year-End Audit Lock' },
    });
    assert.equal(on.status, 200);
    assert.equal(on.json.globalApFreeze, true);

    const blocked = await req('POST', '/api/gate/payment-check', {
      key: AP_KEY,
      body: { vendorId: 'vnd_cloudscale' },
    });
    assert.equal(blocked.status, 423);
    assert.equal(blocked.json.code, 'AP_FREEZE_ACTIVE');

    const off = await req('POST', '/api/governance/ap-freeze', {
      key: RISK_KEY,
      body: { freeze: false },
    });
    assert.equal(off.status, 200);
    assert.equal(off.json.globalApFreeze, false);
  });

  let approvedWaiverId;

  it('23. Dual-Control SoD Exception Waiver workflow (409 self-approval -> distinct approval -> CIWA1 -> gap waived)', async () => {
    const beforeComp = (await req('GET', '/api/vendors/vnd_cyber_short/compliance')).json.compliance;
    assert.equal(beforeComp.uninsuredExposureCents, 600000000); // $3M occ + $3M agg

    const wReq = await req('POST', '/api/waivers', {
      key: PROC_KEY,
      body: {
        vendorId: 'vnd_cyber_short',
        findingCode: 'LIMIT_OCCURRENCE_GAP:CYBER',
        durationDays: 30,
        justification: 'Board approved 30-day bridge while broker binds $5M cyber excess layer',
      },
    });
    assert.equal(wReq.status, 201);
    approvedWaiverId = wReq.json.waiver.id;

    // Request another waiver as RISK_KEY to test self-approval rejection
    const selfReq = await req('POST', '/api/waivers', {
      key: RISK_KEY,
      body: {
        vendorId: 'vnd_cyber_short',
        findingCode: 'LIMIT_AGGREGATE_GAP:CYBER',
        durationDays: 30,
        justification: 'Testing SoD self-approval prevention guard',
      },
    });
    const selfApp = await req('POST', `/api/waivers/${selfReq.json.waiver.id}/approve`, { key: RISK_KEY, body: {} });
    assert.equal(selfApp.status, 409);
    assert.equal(selfApp.json.code, 'SELF_APPROVAL_FORBIDDEN');

    // Distinct Risk Manager approves Procurement Buyer's waiver
    const app = await req('POST', `/api/waivers/${approvedWaiverId}/approve`, { key: RISK_KEY, body: {} });
    assert.equal(app.status, 200);
    assert.ok(app.json.cert.token.startsWith('CIWA1.'));

    const jwks = (await req('GET', '/.well-known/coiforge-keys.json', { key: null })).json;
    assert.equal(verifyWaiverCert(app.json.cert.token, jwks).valid, true);

    const afterComp = (await req('GET', '/api/vendors/vnd_cyber_short/compliance')).json.compliance;
    assert.equal(afterComp.waivedFindingsCount, 1);
    assert.equal(afterComp.uninsuredExposureCents, 300000000);
  });

  it('24. Waiver revocation immediately restores blocking finding & uninsured exposure', async () => {
    const rev = await req('POST', `/api/waivers/${approvedWaiverId}/revoke`, {
      key: RISK_KEY,
      body: { reason: 'Binder failed underwriting' },
    });
    assert.equal(rev.status, 200);
    assert.equal(rev.json.waiver.status, 'REVOKED');

    const comp = (await req('GET', '/api/vendors/vnd_cyber_short/compliance')).json.compliance;
    assert.equal(comp.waivedFindingsCount, 0);
    assert.equal(comp.uninsuredExposureCents, 600000000);
  });

  let radarCertToken;

  it('25. 24-hour Cooldown Portfolio Radar Sweep (CIPS1), 429 cooldown enforcement & autoHoldOnLapse', async () => {
    const sweep1 = await req('POST', '/api/radar/sweep', {
      key: RISK_KEY,
      body: { autoHoldOnLapse: true },
    });
    assert.equal(sweep1.status, 200);
    radarCertToken = sweep1.json.radar.cips1Cert.token;
    assert.ok(radarCertToken.startsWith('CIPS1.'));
    assert.ok(sweep1.json.radar.autoHeldVendors.includes('vnd_eurodev'));

    const sweep2 = await req('POST', '/api/radar/sweep', { key: RISK_KEY, body: {} });
    assert.equal(sweep2.status, 429);
    assert.equal(sweep2.json.code, 'RADAR_COOLDOWN_ACTIVE');

    const forced = await req('POST', '/api/radar/sweep', { key: RISK_KEY, body: { force: true } });
    assert.equal(forced.status, 200);
  });

  it('26. Dual-Key Zero-Downtime Ed25519 JWKS Rotation keeps old & new certificates verifiable', async () => {
    const rot = await req('POST', '/api/security/rotate-signing-key', { key: ADMIN_KEY, body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.keys.length, 2);

    const sweepNew = await req('POST', '/api/radar/sweep', { key: ADMIN_KEY, body: { force: true } });
    const newCips1 = sweepNew.json.radar.cips1Cert.token;

    const jwks = (await req('GET', '/.well-known/coiforge-keys.json', { key: null })).json;
    assert.equal(verifyCoiComplianceCert(sealedCivr1Token, jwks).valid, true);
    assert.equal(verifyRadarCert(radarCertToken, jwks).valid, true);
    assert.equal(verifyRadarCert(newCips1, jwks).valid, true);
  });

  let vaultArtifactId;

  it('27. AES-256-GCM AAD-Bound ACORD 25 Vault: store, decrypt & ciphertext tamper detection (422)', async () => {
    const stored = await req('POST', '/api/vault/artifacts', {
      key: PROC_KEY,
      body: {
        entityId: 'ent_us_hq',
        vendorId: 'vnd_cloudscale',
        filename: 'ACORD25-Endorsement-CG2010.txt',
        content: 'CONFIDENTIAL ENDORSEMENT CG 20 10 04 13 — Apex Cloud Systems Inc.',
        legalHold: true,
      },
    });
    assert.equal(stored.status, 201);
    vaultArtifactId = stored.json.artifact.id;

    const dec = await req('POST', `/api/vault/artifacts/${vaultArtifactId}/decrypt`, {
      key: AUD_KEY,
      body: { reason: 'Annual insurance audit' },
    });
    assert.equal(dec.status, 200);
    assert.match(dec.json.artifact.content, /CG 20 10/);

    // Tamper ciphertext in-memory and verify 422 VAULT_TAMPER_DETECTED
    const rawArt = server.store.getState().vault.artifacts.find((a) => a.id === vaultArtifactId);
    const origHex = rawArt.ciphertextHex;
    rawArt.ciphertextHex = (origHex[0] === 'a' ? 'b' : 'a') + origHex.slice(1);

    const tampered = await req('POST', `/api/vault/artifacts/${vaultArtifactId}/decrypt`, {
      key: AUD_KEY,
      body: { reason: 'Tamper probe' },
    });
    assert.equal(tampered.status, 422);
    assert.equal(tampered.json.code, 'VAULT_TAMPER_DETECTED');

    // Restore original ciphertext for subsequent tests
    rawArt.ciphertextHex = origHex;
  });

  it('28. Vault Zero-Downtime KEK Re-Wrap Rotation preserves decryption across DEKs', async () => {
    const rot = await req('POST', '/api/vault/rotate-kek', { key: ADMIN_KEY, body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.activeKekId, 'kek_v2');
    assert.ok(rot.json.rewrappedDeks >= 1);

    const dec = await req('POST', `/api/vault/artifacts/${vaultArtifactId}/decrypt`, {
      key: RISK_KEY,
      body: { reason: 'Post-KEK rotation verification' },
    });
    assert.equal(dec.status, 200);
    assert.match(dec.json.artifact.content, /CG 20 10/);
  });

  it('29. Vault 7-Year Statutory Liability Legal Hold blocks shred (409), release -> shred -> 410 Gone', async () => {
    const blocked = await req('POST', `/api/vault/artifacts/${vaultArtifactId}/shred`, {
      key: RISK_KEY,
      body: { reason: 'Attempt early shred' },
    });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.json.code, 'LEGAL_HOLD_ACTIVE');

    const release = await req('POST', `/api/vault/artifacts/${vaultArtifactId}/legal-hold`, {
      key: RISK_KEY,
      body: { legalHold: false, reason: 'Statute expired' },
    });
    assert.equal(release.status, 200);

    const shredded = await req('POST', `/api/vault/artifacts/${vaultArtifactId}/shred`, {
      key: RISK_KEY,
      body: { reason: 'Post-retention disposal' },
    });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.artifact.shredded, true);

    const gone = await req('POST', `/api/vault/artifacts/${vaultArtifactId}/decrypt`, {
      key: RISK_KEY,
      body: { reason: 'Should fail 410' },
    });
    assert.equal(gone.status, 410);
    assert.equal(gone.json.code, 'ARTIFACT_SHREDDED');
  });

  let brokerToken;
  let brokerJti;

  it('30. Zero-Leakage Broker Renewal Portal (CIBP1): PIN auth & zero internal spend/notes leakage', async () => {
    const badPin = await req('POST', '/api/portal/auth', {
      key: null,
      body: { inviteId: 'inv_broker_demo_01', pin: '000000' },
    });
    assert.equal(badPin.status, 401);

    const ok = await req('POST', '/api/portal/auth', {
      key: null,
      body: { inviteId: 'inv_broker_demo_01', pin: '739204' },
    });
    assert.equal(ok.status, 200);
    assert.ok(ok.json.token.startsWith('CIBP1.'));
    brokerToken = ok.json.token;
    brokerJti = ok.json.jti;

    const dossier = await req('GET', '/api/portal/dossier', { key: null, token: brokerToken });
    assert.equal(dossier.status, 200);
    assert.equal(dossier.json.vendorId, 'vnd_buildright');
    assert.equal(dossier.json.annualSpendCents, undefined);
    assert.equal(dossier.json.internalRiskNotes, undefined);
    assert.ok(!JSON.stringify(dossier.json).includes('vnd_cloudscale'));
    assert.ok(!JSON.stringify(dossier.json).includes('125000000'));
  });

  it('31. Broker Portal Direct Renewal Submission cures BuildRight gaps to COMPLIANT live', async () => {
    const renew = await req('POST', '/api/portal/renew', {
      key: null,
      token: brokerToken,
      body: {
        certificateNumber: 'ACORD-BR-CURED-2026',
        certificateHolderName: 'Apex Cloud Systems Inc.',
        policies: [
          {
            line: 'CGL',
            policyNumber: 'TRV-CGL-CURED-1',
            carrierNaic: '25658',
            effectiveDate: '2026-01-01',
            expirationDate: futureDate(330),
            perOccurrenceCents: 200000000,
            aggregateCents: 400000000,
            deductibleCents: 1000000,
            endorsements: ['CG_20_10', 'CG_20_37', 'CG_20_01', 'CG_24_04', 'NOC_30'],
          },
          {
            line: 'AUTO',
            policyNumber: 'TRV-AUT-CURED-1',
            carrierNaic: '25658',
            effectiveDate: '2026-01-01',
            expirationDate: futureDate(330),
            perOccurrenceCents: 100000000,
            aggregateCents: 100000000,
            deductibleCents: 500000,
            endorsements: ['NOC_30'],
          },
          {
            line: 'WC',
            policyNumber: 'HRF-WC-CURED-1',
            carrierNaic: '19682',
            effectiveDate: '2026-01-01',
            expirationDate: futureDate(330),
            perOccurrenceCents: 100000000,
            aggregateCents: 100000000,
            deductibleCents: 0,
            statutory: true,
            endorsements: ['WC_00_03_13'],
          },
        ],
      },
    });
    assert.equal(renew.status, 201);
    assert.equal(renew.json.complianceStatus, 'COMPLIANT');
    assert.equal(renew.json.blockingFindingsCount, 0);
  });

  it('32. Broker Portal Instant JTI Revocation immediately invalidates CIBP1 token (401)', async () => {
    const rev = await req('POST', '/api/portal/revoke', {
      key: RISK_KEY,
      body: { jti: brokerJti },
    });
    assert.equal(rev.status, 200);

    const blocked = await req('GET', '/api/portal/dossier', { key: null, token: brokerToken });
    assert.equal(blocked.status, 401);
    assert.equal(blocked.json.code, 'PORTAL_TOKEN_REVOKED');
  });

  it('33. 6-Role Entity-Scoped RBAC enforcement & dynamic API key provisioning', async () => {
    // EU Observer cannot read US vendor
    const euBlocked = await req('GET', '/api/vendors/vnd_cloudscale/compliance', { key: EU_OBS_KEY });
    assert.equal(euBlocked.status, 403);
    assert.equal(euBlocked.json.code, 'ENTITY_SCOPE_FORBIDDEN');

    // EU Observer can read EU vendor
    const euOk = await req('GET', '/api/vendors/vnd_eurodev/compliance', { key: EU_OBS_KEY });
    assert.equal(euOk.status, 200);

    // Procurement cannot approve waivers or rotate keys
    const roleBlocked = await req('POST', '/api/security/rotate-signing-key', { key: PROC_KEY, body: {} });
    assert.equal(roleBlocked.status, 403);
    assert.equal(roleBlocked.json.code, 'FORBIDDEN_ROLE');

    // Admin issues a new scoped AP key
    const newKey = await req('POST', '/api/keys', {
      key: ADMIN_KEY,
      body: { name: 'EU AP Controller', role: 'ap_finance', entityIds: ['ent_eu_ops'] },
    });
    assert.equal(newKey.status, 201);
    assert.ok(newKey.json.key.rawKey.startsWith('ci_apf_'));
  });

  it('34. Prototype pollution defense rejects __proto__ and constructor payloads (400)', async () => {
    const res = await fetch(`${baseUrl}/api/vendors`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_KEY}`, 'Content-Type': 'application/json' },
      body: '{"__proto__":{"polluted":true},"name":"Bad"}',
    });
    assert.equal(res.status, 400);
    const json = await res.json();
    assert.equal(json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  it('35. Hardened Protocol-First + Obfuscated-IP + Hex IPv4-Mapped IPv6 SSRF Guard', async () => {
    const cases = [
      ['file:///etc/passwd', 'SSRF_PROTOCOL_BLOCKED'],
      ['gopher://127.0.0.1:6379/_INFO', 'SSRF_PROTOCOL_BLOCKED'],
      ['http://user:pass@hooks.example.com/cb', 'SSRF_CREDENTIALS_BLOCKED'],
      ['http://2130706433/hook', 'SSRF_OBFUSCATED_IP_BLOCKED'],
      ['http://0x7f000001/hook', 'SSRF_OBFUSCATED_IP_BLOCKED'],
      ['http://0177.0.0.1/hook', 'SSRF_OBFUSCATED_IP_BLOCKED'],
      ['http://169.254.169.254/latest/meta-data/', 'SSRF_PRIVATE_IP_BLOCKED'],
      ['http://[::ffff:169.254.169.254]/latest/meta-data/', 'SSRF_PRIVATE_IP_BLOCKED'],
      ['http://metadata.google.internal/computeMetadata/v1/', 'SSRF_METADATA_BLOCKED'],
      ['http://10.0.0.5/internal', 'SSRF_PRIVATE_IP_BLOCKED'],
    ];
    for (const [badUrl, expectedCode] of cases) {
      const r = await req('POST', '/api/webhooks', { body: { url: badUrl, events: ['*'] } });
      assert.equal(r.status, 400, `Expected 400 for ${badUrl}`);
      assert.equal(r.json.code, expectedCode, `Expected ${expectedCode} for ${badUrl}, got ${r.json.code}`);
    }
  });

  it('36. Live Dual-Secret HMAC-SHA256 Webhook delivery, secret rotation, middleware verify & 1-click replay', async () => {
    const reg = await req('POST', '/api/webhooks', {
      body: { url: webhookSinkUrl, events: ['*'] },
    });
    assert.equal(reg.status, 201);
    const whId = reg.json.webhook.id;
    const secret1 = reg.json.webhook.secret;

    const rot = await req('POST', `/api/webhooks/${whId}/rotate`, { body: {} });
    assert.equal(rot.status, 200);
    const secret2 = rot.json.secret;

    // Trigger an event -> live webhook delivery with both v1 & v1_prev
    receivedWebhooks.length = 0;
    await req('POST', '/api/radar/sweep', { body: { force: true } });
    assert.ok(receivedWebhooks.length >= 1);

    const last = receivedWebhooks[receivedWebhooks.length - 1];
    const sigHeader = last.headers['x-coiforge-signature'];
    assert.ok(sigHeader.includes('v1=') && sigHeader.includes('v1_prev='));
    assert.equal(verifyWebhookSignature(last.rawBody, sigHeader, secret2).valid, true);
    assert.equal(verifyWebhookSignature(last.rawBody, sigHeader, secret1).valid, true);

    // Express webhook middleware verification
    let nextCalled = false;
    const mw = coiForgeWebhookMiddleware({ secrets: [secret2] });
    mw({ headers: last.headers, rawBody: last.rawBody }, {}, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);

    // Replay delivery
    const whList = (await req('GET', '/api/webhooks')).json;
    const dlvId = whList.deliveries[0].id;
    const rep = await req('POST', `/api/webhooks/deliveries/${dlvId}/replay`, { body: {} });
    assert.equal(rep.status, 200);
    assert.equal(rep.json.delivery.status, 'DELIVERED');
    assert.equal(rep.json.delivery.attempts, 2);
  });

  it('37. Live Server-Sent Events (SSE /api/events) streams real-time compliance events', async () => {
    const ssePromise = new Promise((resolve, reject) => {
      const sReq = http.get(`${baseUrl}/api/events?apiKey=${ADMIN_KEY}`, (sRes) => {
        let acc = '';
        sRes.on('data', (chunk) => {
          acc += chunk.toString('utf8');
          if (acc.includes('event: governance.ap_freeze')) {
            sReq.destroy();
            resolve(acc);
          }
        });
      });
      sReq.on('error', (e) => {
        if (e.code !== 'ECONNRESET') reject(e);
      });
      setTimeout(() => {
        sReq.destroy();
        reject(new Error('SSE timeout'));
      }, 3000);
    });

    await new Promise((r) => setTimeout(r, 80));
    await req('POST', '/api/governance/ap-freeze', { body: { freeze: false, reason: 'SSE live ping' } });
    const streamData = await ssePromise;
    assert.ok(streamData.includes('event: connected'));
    assert.ok(streamData.includes('event: governance.ap_freeze'));
  });

  it('38. Wire-verified raw UTF-8 BOM (0xEF 0xBB 0xBF) CSVs & Excel formula-injection neutralization', async () => {
    // Register vendor with formula-injection payload name
    await req('POST', '/api/vendors', {
      body: {
        id: 'vnd_csv_inject',
        entityId: 'ent_us_hq',
        name: '=HYPERLINK("http://evil.test","Click")',
        templateId: 'tpl_advisor_tier4',
        contractStartDate: '2026-01-01',
      },
    });

    for (const expPath of ['/api/exports/compliance.csv', '/api/exports/expiries.csv', '/api/exports/audit.csv']) {
      const r = await req('GET', expPath);
      assert.equal(r.status, 200);
      assert.equal(r.buf[0], 0xef, `${expPath} missing BOM byte 0`);
      assert.equal(r.buf[1], 0xbb, `${expPath} missing BOM byte 1`);
      assert.equal(r.buf[2], 0xbf, `${expPath} missing BOM byte 2`);
      if (expPath === '/api/exports/compliance.csv') {
        assert.ok(r.text.includes("'=HYPERLINK("));
      }
    }
  });

  it('39. XSS-Safe Printable A4 Executive Compliance Pack HTML escapes malicious vendor names', async () => {
    await req('POST', '/api/vendors', {
      body: {
        id: 'vnd_xss_probe',
        entityId: 'ent_us_hq',
        name: '<script>alert("xss")</script> SafeVendor LLC',
        templateId: 'tpl_advisor_tier4',
        contractStartDate: '2026-01-01',
      },
    });
    const html = await req('GET', '/api/exports/compliance-pack.html');
    assert.equal(html.status, 200);
    assert.ok(!html.text.includes('<script>alert("xss")</script>'));
    assert.ok(html.text.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
  });

  it('40. Prometheus /metrics & Public 1-Line Shadow-DOM Widget Posture', async () => {
    const m = await req('GET', '/metrics', { key: null });
    assert.equal(m.status, 200);
    assert.ok(m.text.includes('coiforge_vendors_total'));
    assert.ok(m.text.includes('coiforge_uninsured_exposure_cents'));
    assert.ok(m.text.includes('coiforge_audit_chain_valid 1'));

    const w = await req('GET', '/api/widget/posture?entityId=ent_us_hq', { key: null });
    assert.equal(w.status, 200);
    assert.equal(w.json.entityId, 'ent_us_hq');
    assert.ok(typeof w.json.complianceRateBps === 'number');

    const js = await req('GET', '/widget.js', { key: null });
    assert.equal(js.status, 200);
    assert.ok(js.text.includes('attachShadow'));
  });

  it('41. Official SDK (COIForgeClient) & Express requireVendorCoiCompliant middleware (200 pass vs 451 block)', async () => {
    const client = new COIForgeClient({ baseUrl, apiKey: AP_KEY });
    const summary = await client.getPortfolioSummary('ent_us_hq');
    assert.equal(summary.entityId, 'ent_us_hq');

    const mw = requireVendorCoiCompliant({ client, requireVerifiedSeal: true });

    // Compliant sealed vendor -> next() called
    let passed = false;
    const reqOk = { params: { vendorId: 'vnd_cloudscale' }, body: { invoiceId: 'INV-MW-1', amountCents: 100000 } };
    await mw(reqOk, {}, () => {
      passed = true;
    });
    assert.equal(passed, true);
    assert.equal(reqOk.coiGate.allowed, true);

    // Non-compliant vendor -> HTTP 451 response
    let resStatus = 0;
    let resBody = null;
    const mockRes = {
      status(code) {
        resStatus = code;
        return this;
      },
      json(body) {
        resBody = body;
      },
    };
    await mw({ params: { vendorId: 'vnd_cyber_short' }, body: {} }, mockRes, () => {
      assert.fail('Should not call next for non-compliant vendor');
    });
    assert.equal(resStatus, 451);
    assert.equal(resBody.code, 'COI_PAYMENT_GATE_BLOCKED');
  });

  it('42. Official Async CLI (bin/coiforge.js): status, coi-gate (0/2), gap-check (0/2), lint-template (0/2), verify-cert (0/2)', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'coiforge.js');

    const st = await execFileAsync(process.execPath, [cliPath, 'status', '--url', baseUrl, '--api-key', ADMIN_KEY]);
    assert.ok(JSON.parse(st.stdout).vendorCount >= 4);

    // coi-gate exit 0 on compliant vendor
    const gateOk = await execFileAsync(process.execPath, [
      cliPath,
      'coi-gate',
      '--url',
      baseUrl,
      '--api-key',
      AP_KEY,
      '--vendor',
      'vnd_cloudscale',
      '--require-seal',
    ]);
    assert.equal(JSON.parse(gateOk.stdout).allowed, true);

    // coi-gate exit 2 on non-compliant vendor
    let gateBlockedCode = 0;
    try {
      await execFileAsync(process.execPath, [
        cliPath,
        'coi-gate',
        '--url',
        baseUrl,
        '--api-key',
        ADMIN_KEY,
        '--vendor',
        'vnd_eurodev',
      ]);
    } catch (err) {
      gateBlockedCode = err.code;
    }
    assert.equal(gateBlockedCode, 2);

    // lint-template exit 0 & exit 2
    const goodTplPath = path.join(tmpDir, 'good-tpl.json');
    const badTplPath = path.join(tmpDir, 'bad-tpl.json');
    fs.writeFileSync(
      goodTplPath,
      JSON.stringify({
        name: 'CLI Good Tier',
        minAmBestRating: 'A-',
        requiredLines: [{ line: 'CGL', minPerOccurrenceCents: 100000000, minAggregateCents: 200000000 }],
      })
    );
    fs.writeFileSync(
      badTplPath,
      JSON.stringify({ name: 'CLI Bad Tier', minAmBestRating: 'NR', requiredLines: [] })
    );

    const lintOk = await execFileAsync(process.execPath, [cliPath, 'lint-template', '--file', goodTplPath]);
    assert.equal(JSON.parse(lintOk.stdout).valid, true);

    let lintFailCode = 0;
    try {
      await execFileAsync(process.execPath, [cliPath, 'lint-template', '--file', badTplPath]);
    } catch (err) {
      lintFailCode = err.code;
    }
    assert.equal(lintFailCode, 2);

    // verify-cert exit 0 & exit 2
    const verOk = await execFileAsync(process.execPath, [
      cliPath,
      'verify-cert',
      '--url',
      baseUrl,
      '--token',
      sealedCivr1Token,
      '--prefix',
      'CIVR1',
    ]);
    assert.equal(JSON.parse(verOk.stdout).valid, true);

    let verBadCode = 0;
    try {
      await execFileAsync(process.execPath, [
        cliPath,
        'verify-cert',
        '--url',
        baseUrl,
        '--token',
        'CIVR1.bad.payload.sig',
      ]);
    } catch (err) {
      verBadCode = err.code;
    }
    assert.equal(verBadCode, 2);
  });

  it('43. Strict CSP Hygiene (zero inline scripts/handlers/styles/innerHTML) & 100% UI-to-API Route Parity', async () => {
    const pubDir = path.join(__dirname, '..', 'public');
    for (const htmlFile of ['index.html', 'portal.html']) {
      const content = fs.readFileSync(path.join(pubDir, htmlFile), 'utf8');
      assert.ok(!/<script(?![^>]*\bsrc=)/i.test(content), `${htmlFile} contains inline <script>`);
      assert.ok(!/\son[a-z]+\s*=/i.test(content), `${htmlFile} contains inline event handler`);
      assert.ok(!/\sstyle\s*=/i.test(content), `${htmlFile} contains inline style attribute`);
    }
    for (const jsFile of ['app.js', 'portal.js', 'widget.js']) {
      const content = fs.readFileSync(path.join(pubDir, jsFile), 'utf8');
      assert.ok(!/\.innerHTML\s*=/.test(content), `${jsFile} uses unsafe innerHTML`);
    }

    // Verify every /api/... path referenced in UI bundles exists in server.js
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js'].map((f) => fs.readFileSync(path.join(pubDir, f), 'utf8')).join('\n');
    const matches = Array.from(uiFiles.matchAll(/['"`](\/api\/[a-zA-Z0-9_${}()./-]+)['"`]/g)).map((m) => m[1]);
    assert.ok(matches.length >= 15);
    for (const rawPath of new Set(matches)) {
      const cleanPath = rawPath.split('?')[0];
      const staticPrefix = cleanPath.split('${')[0].replace(/\/+$/, '');
      assert.ok(
        serverSrc.includes(staticPrefix) || serverSrc.includes(staticPrefix.replace('/api/', '\\/api\\/')),
        `UI API route missing in server.js: ${rawPath}`
      );
    }
  });

  it('44. Tamper-Evident SHA-256 Audit Chain verification & AtomicStore persistence across full server restart', async () => {
    const audit = await req('GET', '/api/audit', { key: AUD_KEY });
    assert.equal(audit.status, 200);
    assert.equal(audit.json.verification.valid, true);
    assert.ok(audit.json.verification.count >= 25);

    // Verify tamper detection on a cloned copy
    const cloned = JSON.parse(JSON.stringify(server.store.getState().auditLog));
    cloned[2].actor = 'tampered-attacker';
    const tamperRes = verifyAuditChain(cloned);
    assert.equal(tamperRes.valid, false);
    assert.equal(tamperRes.reason, 'HASH_TAMPER_DETECTED');

    // Restart server from the exact same dataFile and verify persistence
    await server.shutdown();
    server = createServer({ dataFile, allowLocalhostWebhooks: true });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;

    const afterSummary = await req('GET', '/api/portfolio/summary');
    assert.equal(afterSummary.status, 200);
    assert.ok(afterSummary.json.vendorCount >= 7);

    const afterJwks = await req('GET', '/.well-known/coiforge-keys.json', { key: null });
    assert.equal(afterJwks.json.keys.length, 2);
    assert.equal(verifyCoiComplianceCert(sealedCivr1Token, afterJwks.json).valid, true);
  });
});
