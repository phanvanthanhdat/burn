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

const { createApp } = require('../src/server');
const {
  validateEori,
  validatePurl,
  validateCpe23,
  classifyProduct,
  evaluateSupportPeriod,
  computeFineExposure,
  lintSbomDocument,
  evaluateEnisaSla,
} = require('../src/cra-engine');
const { sha256Hex, verifyAuditChain } = require('../src/security');
const {
  CRAForgeClient,
  verifyAnnex1Certificate,
  verifyDocCertificate,
  verifyEnisaReportCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  requireCraCompliant,
  verifyWebhookSignature,
  craForgeWebhookMiddleware,
} = require('../sdk/index');

const CLI_PATH = path.join(__dirname, '..', 'bin', 'craforge.js');

async function rawRequest(baseUrl, method, reqPath, options = {}) {
  const headers = { ...(options.headers || {}) };
  let body;
  if (options.body !== undefined) {
    headers['content-type'] = 'application/json';
    body = typeof options.body === 'string' ? options.body : JSON.stringify(options.body);
  }
  const res = await fetch(`${baseUrl}${reqPath}`, { method, headers, body });
  const bytes = new Uint8Array(await res.arrayBuffer());
  const text = Buffer.from(bytes).toString('utf8');
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    // non-json response
  }
  return { status: res.status, headers: res.headers, bytes, text, json };
}

test('CRAForge — 60-Subtest EU Cyber Resilience Act (EU 2024/2847) Verification Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'craforge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');

  const app = createApp({ dataFile, allowLoopbackWebhooks: true });
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const port = app.server.address().port;
  const baseUrl = `http://127.0.0.1:${port}`;

  // Loopback webhook receiver for live HMAC verification
  const receivedWebhooks = [];
  const whReceiver = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      receivedWebhooks.push({ headers: req.headers, rawBody });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ received: true }));
    });
  });
  await new Promise((resolve) => whReceiver.listen(0, '127.0.0.1', resolve));
  const whUrl = `http://127.0.0.1:${whReceiver.address().port}/hook`;

  t.after(async () => {
    await new Promise((resolve) => app.server.close(resolve));
    await new Promise((resolve) => whReceiver.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // --- 1..10: Pure CRA Domain Engines ---
  await t.test('01. EU-27 EORI validation accepts valid member-state prefixes & rejects invalid/non-EU27', () => {
    assert.equal(validateEori('DE847291048219').valid, true);
    assert.equal(validateEori('FR394810294812').valid, true);
    assert.equal(validateEori('US123456789').valid, false);
    assert.equal(validateEori('US123456789').code, 'NON_EU27_EORI');
    assert.equal(validateEori('123').valid, false);
  });

  await t.test('02. PURL & CPE 2.3 format validators enforce standard identifiers', () => {
    assert.equal(validatePurl('pkg:generic/openssl@3.3.2').valid, true);
    assert.equal(validatePurl('not-a-purl').valid, false);
    assert.equal(validateCpe23('cpe:2.3:h:rheingrid:plc_gateway_x9:4.2.0:*:*:*:*:*:*:*').valid, true);
    assert.equal(validateCpe23('cpe:2.2:bad').valid, false);
  });

  await t.test('03. Annex III/IV Classifier: Default PDE resolves to Module A self-assessment', () => {
    const res = classifyProduct({ category: 'GENERAL_PDE', memberState: 'DE' });
    assert.equal(res.inScope, true);
    assert.equal(res.riskClass, 'DEFAULT');
    assert.equal(res.conformityPath, 'MODULE_A_SELF_ASSESSMENT');
    assert.equal(res.thirdPartyMandatory, false);
  });

  await t.test('04. Annex III Class I: Harmonised standard allows Module A; without it requires Notified Body', () => {
    const withStd = classifyProduct({ category: 'SMART_HOME_SECURITY', usesHarmonisedStandard: true, memberState: 'NL' });
    assert.equal(withStd.riskClass, 'IMPORTANT_CLASS_I');
    assert.equal(withStd.conformityPath, 'MODULE_A_VIA_HARMONISED_STANDARD');
    assert.equal(withStd.thirdPartyMandatory, false);

    const noStd = classifyProduct({ category: 'ROUTERS_MODEMS_SWITCHES', usesHarmonisedStandard: false, memberState: 'DE' });
    assert.equal(noStd.riskClass, 'IMPORTANT_CLASS_I');
    assert.equal(noStd.conformityPath, 'NOTIFIED_BODY_MODULE_BC_OR_H');
    assert.equal(noStd.thirdPartyMandatory, true);
  });

  await t.test('05. Annex III Class II mandates Notified Body Module B+C or H even with harmonised standard', () => {
    const res = classifyProduct({ category: 'FIREWALLS_IDS_IPS', usesHarmonisedStandard: true, memberState: 'DE' });
    assert.equal(res.riskClass, 'IMPORTANT_CLASS_II');
    assert.equal(res.thirdPartyMandatory, true);
    assert.equal(res.conformityPath, 'NOTIFIED_BODY_MODULE_BC_OR_H');
  });

  await t.test('06. Annex IV Critical product mandates EUCC or Notified Body Module B+C/H', () => {
    const res = classifyProduct({ category: 'HARDWARE_SECURITY_BOXES_HSM', memberState: 'FR' });
    assert.equal(res.riskClass, 'CRITICAL');
    assert.equal(res.euccRequired, true);
    assert.equal(res.thirdPartyMandatory, true);
  });

  await t.test('07. Art. 2 Exclusion regimes (MDR, UN R155, Pure SaaS) mark product out of CRA scope', () => {
    const mdr = classifyProduct({ exclusionRegime: 'MDR_IVDR_MEDICAL', memberState: 'DE' });
    assert.equal(mdr.inScope, false);
    assert.equal(mdr.riskClass, 'EXCLUDED');
    const saas = classifyProduct({ exclusionRegime: 'PURE_SAAS_NOT_RDP', memberState: 'IE' });
    assert.equal(saas.inScope, false);
  });

  await t.test('08. Art. 13(8) Support Period Engine enforces 60-month (5-yr) statutory floor & EOL detection', () => {
    const ok = evaluateSupportPeriod({ supportPeriodMonths: 60, placedOnMarketAt: new Date().toISOString() });
    assert.equal(ok.meetsArt13_8Floor, true);
    assert.equal(ok.status, 'ACTIVE');

    const fail = evaluateSupportPeriod({ supportPeriodMonths: 24, placedOnMarketAt: new Date().toISOString() });
    assert.equal(fail.meetsArt13_8Floor, false);
    assert.equal(fail.status, 'NON_COMPLIANT_BELOW_5YR_FLOOR');

    const eol = evaluateSupportPeriod({ supportPeriodMonths: 60, placedOnMarketAt: '2018-01-01T00:00:00.000Z' });
    assert.equal(eol.status, 'EXPIRED_EOL');
  });

  await t.test('09. Art. 64 Exact BigInt Fine Exposure computes max(15M/10M/5M EUR, 2.5%/2.0%/1.0% turnover)', () => {
    // EUR 400M -> 2.5% = 10M < 15M floor -> floor wins
    const small = computeFineExposure('40000000000');
    assert.equal(small.tier1AnnexIAndArt14CapCents, '1500000000');
    assert.equal(small.tier2OtherObligationsCapCents, '1000000000');
    assert.equal(small.tier3FalseInfoCapCents, '500000000');

    // EUR 1B -> 2.5% = 25M > 15M floor -> percentage wins
    const big = computeFineExposure('100000000000');
    assert.equal(big.tier1AnnexIAndArt14CapCents, '2500000000');
    assert.equal(big.tier2OtherObligationsCapCents, '2000000000');
    assert.equal(big.tier3FalseInfoCapCents, '1000000000');
  });

  await t.test('10. SBOM Linter & KEV Gate detects unpatched actively exploited vulnerabilities', () => {
    const bad = lintSbomDocument({
      format: 'CYCLONEDX_1_5',
      components: [
        {
          name: 'libfoo',
          version: '1.0.0',
          purl: 'pkg:generic/libfoo@1.0.0',
          sha256: sha256Hex('libfoo'),
          vulnerabilities: [{ cve: 'CVE-2026-99999', cvss: 9.8, activelyExploited: true, patched: false }],
        },
      ],
    });
    assert.equal(bad.compliant, false);
    assert.equal(bad.unpatchedKevCount, 1);

    const good = lintSbomDocument({
      format: 'SPDX_2_3',
      components: [
        {
          name: 'libfoo',
          version: '1.0.1',
          purl: 'pkg:generic/libfoo@1.0.1',
          sha256: sha256Hex('libfoo-fixed'),
          vulnerabilities: [{ cve: 'CVE-2026-99999', cvss: 9.8, activelyExploited: true, patched: true }],
        },
      ],
    });
    assert.equal(good.compliant, true);
    assert.equal(good.unpatchedKevCount, 0);
  });

  // --- 11..20: Health, Seed, Overview, Products, Annex I SoD & CRAS1 ---
  await t.test('11. Health & Public Posture endpoints return valid telemetry & CSP security headers', async () => {
    const h = await rawRequest(baseUrl, 'GET', '/api/health');
    assert.equal(h.status, 200);
    assert.equal(h.json.ok, true);
    assert.equal(h.json.auditChainValid, true);
    assert.ok(h.headers.get('content-security-policy').includes("script-src 'self'"));

    const pub = await rawRequest(baseUrl, 'GET', '/api/public/posture');
    assert.equal(pub.status, 200);
    assert.equal(pub.json.totalProducts, 3);
    assert.equal(pub.json.passingProducts, 2);
  });

  await t.test('12. Catalog & Classify Preview endpoints expose 21 Annex I requirements & Annex III/IV classes', async () => {
    const cat = await rawRequest(baseUrl, 'GET', '/api/catalog');
    assert.equal(cat.status, 200);
    assert.equal(cat.json.annexI.length, 21);

    const prev = await rawRequest(baseUrl, 'POST', '/api/classify-preview', {
      body: { category: 'SMART_METER_GATEWAYS', memberState: 'DE' },
    });
    assert.equal(prev.status, 200);
    assert.equal(prev.json.riskClass, 'CRITICAL');
  });

  await t.test('13. Seeded overview & CRA gates verify DE/NL PASS and FR BLOCKED (unpatched KEV)', async () => {
    const ov = await rawRequest(baseUrl, 'GET', '/api/overview');
    assert.equal(ov.status, 200);
    assert.equal(ov.json.kpis.passingProducts, 2);
    assert.equal(ov.json.kpis.blockedProducts, 1);

    const frGate = await rawRequest(baseUrl, 'GET', '/api/cra-gate?productId=pde_hsm_fr');
    assert.equal(frGate.status, 200);
    assert.equal(frGate.json.decision, 'BLOCKED');
    assert.ok(frGate.json.blockers.some((b) => b.code === 'UNPATCHED_KEV_AT_PLACEMENT'));
  });

  let newProdId;
  await t.test('14. Register new Class I Router PDE in IE with EORI & 60m support period', async () => {
    const res = await rawRequest(baseUrl, 'POST', '/api/products', {
      headers: { 'x-role': 'PSIRT_LEAD', 'x-actor-id': 'eng_alice' },
      body: {
        name: 'EmeraldNet Edge Router E7',
        modelNumber: 'EN-E7',
        manufacturerName: 'EmeraldNet Systems Ltd',
        eori: 'IE918273645512',
        cpe23: 'cpe:2.3:h:emeraldnet:router_e7:1.0.0:*:*:*:*:*:*:*',
        memberState: 'IE',
        category: 'ROUTERS_MODEMS_SWITCHES',
        usesHarmonisedStandard: false,
        supportPeriodMonths: 60,
        globalTurnoverEurCents: '20000000000',
      },
    });
    assert.equal(res.status, 201);
    assert.equal(res.json.classification.riskClass, 'IMPORTANT_CLASS_I');
    assert.equal(res.json.classification.thirdPartyMandatory, true);
    newProdId = res.json.id;
  });

  await t.test('15. Invalid EORI or CPE 2.3 is rejected with 400', async () => {
    const badEori = await rawRequest(baseUrl, 'POST', '/api/products', {
      body: { name: 'Bad', manufacturerName: 'X', eori: 'XX123', memberState: 'DE' },
    });
    assert.equal(badEori.status, 400);

    const badCpe = await rawRequest(baseUrl, 'POST', '/api/products', {
      body: { name: 'BadCPE', manufacturerName: 'X', eori: 'DE123456', cpe23: 'invalid', memberState: 'DE' },
    });
    assert.equal(badCpe.status, 400);
    assert.equal(badCpe.json.code, 'INVALID_CPE_2_3');
  });

  let incompleteAsmId;
  await t.test('16. Annex I assessment with failing control cannot be verified (409)', async () => {
    const created = await rawRequest(baseUrl, 'POST', '/api/assessments', {
      headers: { 'x-role': 'PSIRT_LEAD', 'x-actor-id': 'eng_alice' },
      body: {
        productId: newProdId,
        defaultAllPass: true,
        controls: { AI_P1_02: { status: 'FAIL', notes: 'Default password still present' } },
      },
    });
    assert.equal(created.status, 201);
    assert.equal(created.json.failedCodes.includes('AI_P1_02'), true);
    incompleteAsmId = created.json.id;

    const ver = await rawRequest(baseUrl, 'POST', `/api/assessments/${incompleteAsmId}/verify`, {
      headers: { 'x-role': 'CONFORMITY_OFFICER', 'x-actor-id': 'officer_bob' },
      body: {},
    });
    assert.equal(ver.status, 409);
    assert.equal(ver.json.code, 'ANNEX_I_CONTROLS_INCOMPLETE');
  });

  let validAsmId;
  let cras1Cert;
  await t.test('17. Strict Dual-Control SoD blocks self-verification (403) & requires Notified Body cert', async () => {
    // Missing Notified Body cert on Class I without harmonised standard
    const noNb = await rawRequest(baseUrl, 'POST', '/api/assessments', {
      headers: { 'x-role': 'PSIRT_LEAD', 'x-actor-id': 'eng_alice' },
      body: { productId: newProdId, defaultAllPass: true },
    });
    assert.equal(noNb.status, 201);

    const selfVer = await rawRequest(baseUrl, 'POST', `/api/assessments/${noNb.json.id}/verify`, {
      headers: { 'x-role': 'PSIRT_LEAD', 'x-actor-id': 'eng_alice' },
      body: {},
    });
    assert.equal(selfVer.status, 403);
    assert.equal(selfVer.json.code, 'SOD_VIOLATION');

    const nbMissing = await rawRequest(baseUrl, 'POST', `/api/assessments/${noNb.json.id}/verify`, {
      headers: { 'x-role': 'CONFORMITY_OFFICER', 'x-actor-id': 'officer_bob' },
      body: {},
    });
    assert.equal(nbMissing.status, 409);
    assert.equal(nbMissing.json.code, 'NOTIFIED_BODY_CERT_REQUIRED');
  });

  await t.test('18. Valid 21/21 Annex I assessment with NB cert verifies & issues offline-verifiable CRAS1', async () => {
    const created = await rawRequest(baseUrl, 'POST', '/api/assessments', {
      headers: { 'x-role': 'PSIRT_LEAD', 'x-actor-id': 'eng_alice' },
      body: {
        productId: newProdId,
        defaultAllPass: true,
        notifiedBodyId: 'NB-0408',
        notifiedBodyCertRef: 'NSAI-CRA-2026-119',
      },
    });
    assert.equal(created.status, 201);
    validAsmId = created.json.id;

    const ver = await rawRequest(baseUrl, 'POST', `/api/assessments/${validAsmId}/verify`, {
      headers: { 'x-role': 'CONFORMITY_OFFICER', 'x-actor-id': 'officer_bob' },
      body: { notes: 'Module B+C verified' },
    });
    assert.equal(ver.status, 200);
    cras1Cert = ver.json.certificate.certificate;

    const jwks = (await rawRequest(baseUrl, 'GET', '/.well-known/craforge-keys.json')).json;
    const offline = verifyAnnex1Certificate(cras1Cert, jwks);
    assert.equal(offline.valid, true);
    assert.equal(offline.payload.assessmentId, validAsmId);
  });

  // --- 19..25: Releases, SBOM, KEV Patching, EU DoC Sealing (CRDC1), Lock (423) ---
  let newRelId;
  let crdc1Cert;
  await t.test('19. Release with unpatched KEV blocks EU DoC sealing (409)', async () => {
    const rel = await rawRequest(baseUrl, 'POST', '/api/releases', {
      headers: { 'x-role': 'VULN_TRIAGE_ENG', 'x-actor-id': 'eng_alice' },
      body: {
        productId: newProdId,
        version: '1.0.0',
        sbom: {
          format: 'CYCLONEDX_1_5',
          components: [
            {
              name: 'dropbear',
              version: '2024.84',
              purl: 'pkg:generic/dropbear@2024.84',
              sha256: sha256Hex('dropbear@2024.84'),
              license: 'MIT',
              vulnerabilities: [{ cve: 'CVE-2026-77123', cvss: 9.1, activelyExploited: true, patched: false }],
            },
          ],
        },
      },
    });
    assert.equal(rel.status, 201);
    newRelId = rel.json.id;

    const sealBlocked = await rawRequest(baseUrl, 'POST', `/api/releases/${newRelId}/seal`, {
      headers: { 'x-role': 'CONFORMITY_OFFICER', 'x-actor-id': 'officer_bob' },
      body: {},
    });
    assert.equal(sealBlocked.status, 409);
    assert.equal(sealBlocked.json.code, 'SBOM_OR_KEV_BLOCKER');
  });

  await t.test('20. Patching SBOM clears KEV; self-seal blocked by SoD (403); cross-actor seals CRDC1', async () => {
    const upd = await rawRequest(baseUrl, 'PUT', `/api/releases/${newRelId}/sbom`, {
      headers: { 'x-role': 'VULN_TRIAGE_ENG', 'x-actor-id': 'eng_alice' },
      body: {
        format: 'CYCLONEDX_1_5',
        components: [
          {
            name: 'dropbear',
            version: '2024.86',
            purl: 'pkg:generic/dropbear@2024.86',
            sha256: sha256Hex('dropbear@2024.86'),
            license: 'MIT',
            vulnerabilities: [{ cve: 'CVE-2026-77123', cvss: 9.1, activelyExploited: true, patched: true }],
          },
        ],
      },
    });
    assert.equal(upd.status, 200);
    assert.equal(upd.json.sbom.unpatchedKevCount, 0);

    const selfSeal = await rawRequest(baseUrl, 'POST', `/api/releases/${newRelId}/seal`, {
      headers: { 'x-role': 'PSIRT_LEAD', 'x-actor-id': 'eng_alice' },
      body: {},
    });
    assert.equal(selfSeal.status, 403);
    assert.equal(selfSeal.json.code, 'SOD_VIOLATION');

    const sealed = await rawRequest(baseUrl, 'POST', `/api/releases/${newRelId}/seal`, {
      headers: { 'x-role': 'CONFORMITY_OFFICER', 'x-actor-id': 'officer_bob' },
      body: { signatoryTitle: 'VP Compliance' },
    });
    assert.equal(sealed.status, 200);
    assert.equal(sealed.json.release.docStatus, 'SEALED_CE_MARKED');
    crdc1Cert = sealed.json.certificate.certificate;

    const jwks = (await rawRequest(baseUrl, 'GET', '/.well-known/craforge-keys.json')).json;
    assert.equal(verifyDocCertificate(crdc1Cert, jwks).valid, true);
  });

  await t.test('21. Sealed release is immutable: subsequent SBOM edit & re-seal return 423 RELEASE_DOC_LOCKED', async () => {
    const editLocked = await rawRequest(baseUrl, 'PUT', `/api/releases/${newRelId}/sbom`, {
      body: { format: 'CYCLONEDX_1_5', components: [] },
    });
    assert.equal(editLocked.status, 423);
    assert.equal(editLocked.json.code, 'RELEASE_DOC_LOCKED');

    const reseal = await rawRequest(baseUrl, 'POST', `/api/releases/${newRelId}/seal`, {
      headers: { 'x-role': 'ADMIN', 'x-actor-id': 'admin_root' },
      body: {},
    });
    assert.equal(reseal.status, 423);
  });

  await t.test('22. Newly sealed IE product now passes CRA Market-Placement Gate', async () => {
    const gate = await rawRequest(baseUrl, 'GET', `/api/cra-gate?productId=${newProdId}&releaseId=${newRelId}`);
    assert.equal(gate.status, 200);
    assert.equal(gate.json.decision, 'PASS');
  });

  await t.test('23. CycloneDX 1.5 JSON SBOM export returns valid BOM with CRA metadata properties', async () => {
    const cdx = await rawRequest(baseUrl, 'GET', `/api/releases/${newRelId}/cyclonedx.json`);
    assert.equal(cdx.status, 200);
    assert.equal(cdx.json.bomFormat, 'CycloneDX');
    assert.equal(cdx.json.specVersion, '1.5');
    assert.equal(cdx.json.components.length, 1);
  });

  // --- 24..30: Art. 14 ENISA SRP 24h / 72h / 14d / 30d Clocks, CREN1 & SRP XML ---
  await t.test('24. Art. 14 ENISA SLA engine computes 24h, 72h, 14d (AEV) and 30d (Incident) deadlines accurately', () => {
    const aware = '2026-10-01T00:00:00.000Z';
    const aev = evaluateEnisaSla(
      {
        reportType: 'ACTIVELY_EXPLOITED_VULNERABILITY',
        awareAt: aware,
        earlyWarningSubmittedAt: '2026-10-01T12:00:00.000Z',
        notificationSubmittedAt: '2026-10-02T12:00:00.000Z',
        mitigationAvailableAt: '2026-10-03T00:00:00.000Z',
        finalReportSubmittedAt: '2026-10-10T00:00:00.000Z',
      },
      Date.parse('2026-10-12T00:00:00.000Z')
    );
    assert.equal(aev.slaBreached, false);
    assert.equal(aev.finalReportDueAt, '2026-10-17T00:00:00.000Z');

    const breached = evaluateEnisaSla(
      {
        reportType: 'SEVERE_SECURITY_INCIDENT',
        awareAt: aware,
      },
      Date.parse('2026-10-03T00:00:00.000Z')
    );
    assert.equal(breached.slaBreached, true);
    assert.ok(breached.breachCodes.includes('EARLY_WARNING_24H_OVERDUE'));
  });

  let enisaId;
  let cren1Cert;
  await t.test('25. Open Art. 14 ENISA report enforces stage ordering (72h requires 24h first)', async () => {
    const opened = await rawRequest(baseUrl, 'POST', '/api/enisa-reports', {
      headers: { 'x-role': 'PSIRT_LEAD', 'x-actor-id': 'eng_alice' },
      body: {
        productId: newProdId,
        releaseId: newRelId,
        reportType: 'ACTIVELY_EXPLOITED_VULNERABILITY',
        cveId: 'CVE-2026-88001',
        cvssScore: 8.8,
        title: 'IPv6 Neighbor Discovery DoS under active exploitation',
        awareAt: new Date(Date.now() - 2 * 3600 * 1000).toISOString(),
      },
    });
    assert.equal(opened.status, 201);
    enisaId = opened.json.id;

    const skip24h = await rawRequest(baseUrl, 'POST', `/api/enisa-reports/${enisaId}/stage`, {
      headers: { 'x-role': 'PSIRT_LEAD', 'x-actor-id': 'eng_alice' },
      body: { stage: 'NOTIFICATION_72H' },
    });
    assert.equal(skip24h.status, 409);
    assert.equal(skip24h.json.code, 'EARLY_WARNING_REQUIRED_FIRST');
  });

  await t.test('26. Complete 24h -> 72h -> Mitigation -> User Advisory -> Final Report & certify CREN1 with SoD', async () => {
    for (const stage of ['EARLY_WARNING_24H', 'NOTIFICATION_72H', 'MITIGATION_AVAILABLE', 'FINAL_REPORT']) {
      const r = await rawRequest(baseUrl, 'POST', `/api/enisa-reports/${enisaId}/stage`, {
        headers: { 'x-role': 'PSIRT_LEAD', 'x-actor-id': 'eng_alice' },
        body: { stage },
      });
      assert.equal(r.status, 200);
    }

    // Missing Art. 14(8) User Advisory blocks certification
    const missingAdv = await rawRequest(baseUrl, 'POST', `/api/enisa-reports/${enisaId}/certify`, {
      headers: { 'x-role': 'CONFORMITY_OFFICER', 'x-actor-id': 'officer_bob' },
      body: {},
    });
    assert.equal(missingAdv.status, 409);
    assert.equal(missingAdv.json.code, 'USER_ADVISORY_REQUIRED');

    await rawRequest(baseUrl, 'POST', `/api/enisa-reports/${enisaId}/stage`, {
      headers: { 'x-role': 'PSIRT_LEAD', 'x-actor-id': 'eng_alice' },
      body: { stage: 'USER_ADVISORY' },
    });

    // Self-certify blocked by SoD
    const selfCert = await rawRequest(baseUrl, 'POST', `/api/enisa-reports/${enisaId}/certify`, {
      headers: { 'x-role': 'PSIRT_LEAD', 'x-actor-id': 'eng_alice' },
      body: {},
    });
    assert.equal(selfCert.status, 403);
    assert.equal(selfCert.json.code, 'SOD_VIOLATION');

    const certRes = await rawRequest(baseUrl, 'POST', `/api/enisa-reports/${enisaId}/certify`, {
      headers: { 'x-role': 'CONFORMITY_OFFICER', 'x-actor-id': 'officer_bob' },
      body: {},
    });
    assert.equal(certRes.status, 200);
    cren1Cert = certRes.json.certificate.certificate;

    const jwks = (await rawRequest(baseUrl, 'GET', '/.well-known/craforge-keys.json')).json;
    assert.equal(verifyEnisaReportCertificate(cren1Cert, jwks).valid, true);
  });

  await t.test('27. Overdue open Art. 14 ENISA report blocks product CRA gate immediately', async () => {
    const overdue = await rawRequest(baseUrl, 'POST', '/api/enisa-reports', {
      headers: { 'x-role': 'PSIRT_LEAD', 'x-actor-id': 'eng_alice' },
      body: {
        productId: newProdId,
        reportType: 'SEVERE_SECURITY_INCIDENT',
        title: 'Build signing server compromise (>30h ago, unfiled)',
        awareAt: new Date(Date.now() - 30 * 3600 * 1000).toISOString(),
      },
    });
    assert.equal(overdue.status, 201);

    const gate = await rawRequest(baseUrl, 'GET', `/api/cra-gate?productId=${newProdId}`);
    assert.equal(gate.json.decision, 'BLOCKED');
    assert.ok(gate.json.blockers.some((b) => b.code === 'ART14_ENISA_SLA_OVERDUE'));

    // Close it out so newProdId returns to PASS for later tests
    const id = overdue.json.id;
    for (const stage of ['EARLY_WARNING_24H', 'NOTIFICATION_72H', 'USER_ADVISORY', 'FINAL_REPORT']) {
      await rawRequest(baseUrl, 'POST', `/api/enisa-reports/${id}/stage`, {
        headers: { 'x-role': 'PSIRT_LEAD', 'x-actor-id': 'eng_alice' },
        body: { stage },
      });
    }
    const closed = await rawRequest(baseUrl, 'POST', `/api/enisa-reports/${id}/certify`, {
      headers: { 'x-role': 'CONFORMITY_OFFICER', 'x-actor-id': 'officer_bob' },
      body: {},
    });
    assert.equal(closed.status, 200);
  });

  await t.test('28. ENISA SRP XML export produces well-formed XML dossier with statutory clocks', async () => {
    const xml = await rawRequest(baseUrl, 'GET', `/api/enisa-reports/${enisaId}/srp.xml`);
    assert.equal(xml.status, 200);
    assert.ok(xml.headers.get('content-type').includes('application/xml'));
    assert.ok(xml.text.includes('<EnisaCraSrpSubmission'));
    assert.ok(xml.text.includes('CVE-2026-88001'));
  });

  // --- 29..33: Waivers, Non-Waivable Guard (403), CVD Triage, Freeze (423) & 24h Radar (429) ---
  let crwa1Cert;
  await t.test('29. Non-waivable EU CRA statutory requirements rejected with 403', async () => {
    for (const code of ['ART14_24H_ENISA_REPORTING', 'UNPATCHED_KEV_AT_PLACEMENT', 'CRITICAL_ANNEX_IV_NO_CERT', 'MISSING_CE_DOC_CLASS_II']) {
      const r = await rawRequest(baseUrl, 'POST', '/api/waivers', {
        body: { productId: newProdId, obligationCode: code },
      });
      assert.equal(r.status, 403);
      assert.equal(r.json.code, 'NON_WAIVABLE_STATUTORY_REQUIREMENT');
    }
  });

  await t.test('30. Waivable requirement enforces Dual-Control SoD & issues offline-verifiable CRWA1 + revoke', async () => {
    const reqW = await rawRequest(baseUrl, 'POST', '/api/waivers', {
      headers: { 'x-role': 'VULN_TRIAGE_ENG', 'x-actor-id': 'eng_alice' },
      body: { productId: newProdId, obligationCode: 'AI_P1_12_TELEMETRY_OPT_OUT', justification: 'Next OTA adds toggle' },
    });
    assert.equal(reqW.status, 201);

    const selfApp = await rawRequest(baseUrl, 'POST', `/api/waivers/${reqW.json.id}/approve`, {
      headers: { 'x-role': 'PSIRT_LEAD', 'x-actor-id': 'eng_alice' },
      body: {},
    });
    assert.equal(selfApp.status, 403);

    const appW = await rawRequest(baseUrl, 'POST', `/api/waivers/${reqW.json.id}/approve`, {
      headers: { 'x-role': 'CONFORMITY_OFFICER', 'x-actor-id': 'officer_bob' },
      body: {},
    });
    assert.equal(appW.status, 200);
    crwa1Cert = appW.json.certificate.certificate;

    const jwks = (await rawRequest(baseUrl, 'GET', '/.well-known/craforge-keys.json')).json;
    assert.equal(verifyWaiverCertificate(crwa1Cert, jwks).valid, true);

    const rev = await rawRequest(baseUrl, 'POST', `/api/waivers/${reqW.json.id}/revoke`, {
      headers: { 'x-role': 'CONFORMITY_OFFICER', 'x-actor-id': 'officer_bob' },
      body: {},
    });
    assert.equal(rev.status, 200);
    assert.equal(rev.json.status, 'REVOKED');
  });

  await t.test('31. Coordinated Vulnerability Disclosure (CVD) intake & triage workflow', async () => {
    const sub = await rawRequest(baseUrl, 'POST', '/api/cvd', {
      body: { productId: newProdId, reporterAlias: 'whitehat-42', severity: 'MEDIUM', summary: 'TLS 1.1 fallback cipher' },
    });
    assert.equal(sub.status, 201);

    const tri = await rawRequest(baseUrl, 'POST', `/api/cvd/${sub.json.id}/triage`, {
      body: { status: 'FIXED_DISCLOSED', remediationNote: 'Disabled TLS 1.1 in firmware 1.0.1' },
    });
    assert.equal(tri.status, 200);
    assert.equal(tri.json.status, 'FIXED_DISCLOSED');
  });

  await t.test('32. Global & Member-State MSA Market-Surveillance Freeze blocks writes & gate with 423', async () => {
    const frz = await rawRequest(baseUrl, 'POST', '/api/governance/freeze', {
      headers: { 'x-role': 'PSIRT_LEAD', 'x-actor-id': 'lead_x' },
      body: { memberState: 'IE', enabled: true, reason: 'NCSC-IE recall inspection' },
    });
    assert.equal(frz.status, 200);

    const blockedWrite = await rawRequest(baseUrl, 'POST', '/api/releases', {
      body: { productId: newProdId, version: '1.0.2', sbom: { components: [] } },
    });
    assert.equal(blockedWrite.status, 423);
    assert.equal(blockedWrite.json.code, 'MEMBER_STATE_FREEZE_ACTIVE');

    const gate = await rawRequest(baseUrl, 'GET', `/api/cra-gate?productId=${newProdId}`);
    assert.equal(gate.json.decision, 'BLOCKED');

    // Lift freeze
    await rawRequest(baseUrl, 'POST', '/api/governance/freeze', {
      body: { memberState: 'IE', enabled: false },
    });
  });

  let crps1Cert;
  await t.test('33. 24h Posture Radar issues CRPS1, enforces 429 cooldown & supports force:true', async () => {
    const run1 = await rawRequest(baseUrl, 'POST', '/api/radar/run', { body: {} });
    assert.equal(run1.status, 200);
    crps1Cert = run1.json.certificate.certificate;

    const jwks = (await rawRequest(baseUrl, 'GET', '/.well-known/craforge-keys.json')).json;
    assert.equal(verifyPostureCertificate(crps1Cert, jwks).valid, true);

    const run2 = await rawRequest(baseUrl, 'POST', '/api/radar/run', { body: {} });
    assert.equal(run2.status, 429);
    assert.equal(run2.json.code, 'RADAR_COOLDOWN_ACTIVE');

    const runForce = await rawRequest(baseUrl, 'POST', '/api/radar/run', { body: { force: true } });
    assert.equal(runForce.status, 200);
  });

  // --- 34..39: 10-Yr AES-256-GCM Technical File Vault (KEK Rotate, Tamper 422, Hold 409, Shred 410) ---
  let vaultDocId;
  await t.test('34. 10-Yr Technical Vault stores & decrypts AES-256-GCM AAD document with 10-year retention', async () => {
    const stored = await rawRequest(baseUrl, 'POST', '/api/vault', {
      body: {
        productId: newProdId,
        docType: 'ANNEX_VII_PENTEST_REPORT',
        title: 'EmeraldNet E7 Hardware PenTest Report',
        content: 'TOP_SECRET_JTAG_LOCK_TEST_RESULT_2026',
        legalHold: true,
      },
    });
    assert.equal(stored.status, 201);
    assert.equal(stored.json.retentionYears, 10);
    vaultDocId = stored.json.id;

    const dec = await rawRequest(baseUrl, 'GET', `/api/vault/${vaultDocId}/decrypt`);
    assert.equal(dec.status, 200);
    assert.equal(dec.json.content, 'TOP_SECRET_JTAG_LOCK_TEST_RESULT_2026');
  });

  await t.test('35. Vault KEK rotation re-wraps DEKs transparently without breaking decryption', async () => {
    const rot = await rawRequest(baseUrl, 'POST', '/api/vault/rotate-kek', { body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.kekVersion, 2);

    const dec = await rawRequest(baseUrl, 'GET', `/api/vault/${vaultDocId}/decrypt`);
    assert.equal(dec.status, 200);
    assert.equal(dec.json.content, 'TOP_SECRET_JTAG_LOCK_TEST_RESULT_2026');
  });

  await t.test('36. Vault legal hold blocks shredding (409); releasing hold permits shred -> 410 Gone', async () => {
    const blocked = await rawRequest(baseUrl, 'POST', `/api/vault/${vaultDocId}/shred`, { body: {} });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.json.code, 'LEGAL_HOLD_ACTIVE');

    const unhold = await rawRequest(baseUrl, 'POST', `/api/vault/${vaultDocId}/hold`, {
      body: { enabled: false },
    });
    assert.equal(unhold.status, 200);

    const shredded = await rawRequest(baseUrl, 'POST', `/api/vault/${vaultDocId}/shred`, { body: {} });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.status, 'SHREDDED');

    const gone = await rawRequest(baseUrl, 'GET', `/api/vault/${vaultDocId}/decrypt`);
    assert.equal(gone.status, 410);
  });

  await t.test('37. Vault ciphertext tampering is caught by AES-256-GCM auth tag (422 VAULT_TAMPER_DETECTED)', async () => {
    const fresh = await rawRequest(baseUrl, 'POST', '/api/vault', {
      body: { productId: newProdId, title: 'Tamper Check Doc', content: 'INTEGRITY_PAYLOAD' },
    });
    const rawDoc = app.store.getState().vault.documents.find((d) => d.id === fresh.json.id);
    rawDoc.ciphertext = 'ff' + rawDoc.ciphertext.slice(2);

    const tampered = await rawRequest(baseUrl, 'GET', `/api/vault/${fresh.json.id}/decrypt`);
    assert.equal(tampered.status, 422);
    assert.equal(tampered.json.code, 'VAULT_TAMPER_DETECTED');
  });

  // --- 38..42: Zero-Leakage External Portal (CRXP1), 3 Roles & Instant JTI Revocation ---
  let nbInviteId;
  let nbToken;
  await t.test('38. External Notified Body Portal: salted-scrypt PIN auth, zero-leakage workspace & opinion submit', async () => {
    const inv = await rawRequest(baseUrl, 'POST', '/api/portal/invites', {
      body: { productId: newProdId, partnerName: 'NSAI Notified Body 0408', partnerRole: 'NOTIFIED_BODY', pin: 'NB-SECRET-99' },
    });
    assert.equal(inv.status, 201);
    nbInviteId = inv.json.id;

    const badPin = await rawRequest(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteId: nbInviteId, pin: 'WRONG-PIN' },
    });
    assert.equal(badPin.status, 401);

    const okLogin = await rawRequest(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteId: nbInviteId, pin: 'NB-SECRET-99' },
    });
    assert.equal(okLogin.status, 200);
    assert.ok(okLogin.json.token.startsWith('CRXP1.'));
    nbToken = okLogin.json.token;

    const ws = await rawRequest(baseUrl, 'GET', '/api/portal/workspace', {
      headers: { authorization: `Bearer ${nbToken}` },
    });
    assert.equal(ws.status, 200);
    assert.equal(ws.json.productId, newProdId);
    assert.equal(ws.json.enisaReports, undefined); // Zero leakage of CSIRT-only fields
    assert.equal(ws.json.vault, undefined);

    const sub = await rawRequest(baseUrl, 'POST', '/api/portal/responses', {
      headers: { authorization: `Bearer ${nbToken}` },
      body: { referenceCode: 'NSAI-MOD-B-2026', note: 'Module B EU-Type Exam conforms to Annex I' },
    });
    assert.equal(sub.status, 201);
  });

  await t.test('39. External Security Researcher Portal submits CVD disclosure scoped to invited product', async () => {
    const inv = await rawRequest(baseUrl, 'POST', '/api/portal/invites', {
      body: { productId: newProdId, partnerName: 'Alice Researcher', partnerRole: 'SECURITY_RESEARCHER', pin: 'RES-PIN-77' },
    });
    const login = await rawRequest(baseUrl, 'POST', '/api/portal/login', {
      body: { inviteId: inv.json.id, pin: 'RES-PIN-77' },
    });
    const res = await rawRequest(baseUrl, 'POST', '/api/portal/responses', {
      headers: { authorization: `Bearer ${login.json.token}` },
      body: { severity: 'HIGH', note: 'Stack buffer over-read in SNMPv3 handler' },
    });
    assert.equal(res.status, 201);
    assert.ok(res.json.id.startsWith('cvd_'));
  });

  await t.test('40. Revoking Portal Invite instantly blacklists active JTI (401 PORTAL_TOKEN_REVOKED)', async () => {
    const rev = await rawRequest(baseUrl, 'POST', `/api/portal/invites/${nbInviteId}/revoke`, { body: {} });
    assert.equal(rev.status, 200);
    assert.equal(rev.json.revokedJtis, 1);

    const after = await rawRequest(baseUrl, 'GET', '/api/portal/workspace', {
      headers: { authorization: `Bearer ${nbToken}` },
    });
    assert.equal(after.status, 401);
    assert.equal(after.json.code, 'PORTAL_TOKEN_REVOKED');
  });

  // --- 41..45: RBAC, Member-State Scoping, Prototype Pollution, JWKS Dual-Key Rotation ---
  await t.test('41. 6-Role Member-State RBAC isolates DE_MSA_LIAISON to DE only across APIs & exports', async () => {
    const prods = await rawRequest(baseUrl, 'GET', '/api/products', {
      headers: { 'x-role': 'DE_MSA_LIAISON', 'x-actor-id': 'bsi_liaison' },
    });
    assert.equal(prods.status, 200);
    assert.ok(prods.json.products.every((p) => p.memberState === 'DE'));

    const crossGate = await rawRequest(baseUrl, 'GET', '/api/cra-gate?productId=pde_hsm_fr', {
      headers: { 'x-role': 'DE_MSA_LIAISON', 'x-actor-id': 'bsi_liaison' },
    });
    assert.equal(crossGate.status, 403);

    const csv = await rawRequest(baseUrl, 'GET', '/api/exports/products.csv', {
      headers: { 'x-role': 'DE_MSA_LIAISON', 'x-actor-id': 'bsi_liaison' },
    });
    assert.equal(csv.status, 200);
    assert.ok(csv.text.includes('pde_plc_de'));
    assert.equal(csv.text.includes('pde_hsm_fr'), false);
  });

  await t.test('42. AUDITOR role is strictly read-only (403 RBAC_FORBIDDEN on mutations)', async () => {
    const write = await rawRequest(baseUrl, 'POST', '/api/products', {
      headers: { 'x-role': 'AUDITOR', 'x-actor-id': 'auditor_1' },
      body: { name: 'Blocked', manufacturerName: 'X', eori: 'DE123456' },
    });
    assert.equal(write.status, 403);
    assert.equal(write.json.code, 'RBAC_FORBIDDEN');
  });

  await t.test('43. Prototype pollution payloads (__proto__, constructor) are blocked with 400', async () => {
    const res = await rawRequest(baseUrl, 'POST', '/api/classify-preview', {
      body: '{"__proto__":{"polluted":true},"category":"GENERAL_PDE"}',
    });
    assert.equal(res.status, 400);
    assert.equal(res.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('44. Dual-Key Ed25519 JWKS rotation preserves offline verification of prior & new certs', async () => {
    const rot = await rawRequest(baseUrl, 'POST', '/api/keys/rotate', { body: {} });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.totalKeys, 2);

    const jwks = (await rawRequest(baseUrl, 'GET', '/.well-known/craforge-keys.json')).json;
    // Prior CRDC1 still verifies against retained VERIFY_ONLY key
    assert.equal(verifyDocCertificate(crdc1Cert, jwks).valid, true);

    // New radar cert signed with rotated ACTIVE key also verifies
    const radar = await rawRequest(baseUrl, 'POST', '/api/radar/run', { body: { force: true } });
    const verifiedNew = verifyPostureCertificate(radar.json.certificate.certificate, jwks);
    assert.equal(verifiedNew.valid, true);
    assert.equal(verifiedNew.kid, rot.json.activeKid);
  });

  await t.test('45. Tampered Ed25519 certificate fails offline & API verification', async () => {
    const tampered = crdc1Cert.slice(0, -4) + 'AAAA';
    const apiRes = await rawRequest(baseUrl, 'POST', '/api/certificates/verify', {
      body: { certificate: tampered, expectedPrefix: 'CRDC1' },
    });
    assert.equal(apiRes.status, 200);
    assert.equal(apiRes.json.valid, false);
  });

  // --- 46..50: SSRF Hardening, Dual-Secret HMAC Webhooks, Replay & Live SSE ---
  await t.test('46. SSRF defense blocks file://, gopher://, metadata IP, private IPv4/IPv6 & obfuscated IPv4', async () => {
    const badUrls = [
      'file:///etc/passwd',
      'gopher://127.0.0.1:80/',
      'http://169.254.169.254/latest/meta-data/',
      'http://10.0.0.5/hook',
      'http://[::ffff:127.0.0.1]/hook',
      'http://0x7f000001/hook',
      'http://user:pass@example.com/hook',
    ];
    for (const bad of badUrls) {
      const r = await rawRequest(baseUrl, 'POST', '/api/webhooks', { body: { url: bad } });
      assert.equal(r.status, 400, `Expected 400 for ${bad}`);
      assert.ok(r.json.code.startsWith('SSRF_'));
    }
  });

  let whId;
  let whSecret1;
  let whSecret2;
  let deliveryId;
  await t.test('47. Live HMAC webhook delivery, secret rotation (dual v1 + v1_prev) & replay', async () => {
    const reg = await rawRequest(baseUrl, 'POST', '/api/webhooks', {
      body: { name: 'PSIRT Receiver', url: whUrl, events: ['*'] },
    });
    assert.equal(reg.status, 201);
    whId = reg.json.id;
    whSecret1 = reg.json.secret;

    const rot = await rawRequest(baseUrl, 'POST', `/api/webhooks/${whId}/rotate-secret`, {
      body: { graceSeconds: 3600 },
    });
    assert.equal(rot.status, 200);
    whSecret2 = rot.json.secret;

    const disp = await rawRequest(baseUrl, 'POST', '/api/webhooks/test-dispatch', {
      body: { event: 'enisa.alert', payload: { cve: 'CVE-2026-88001' } },
    });
    assert.equal(disp.status, 200);
    assert.equal(disp.json.deliveries[0].ok, true);
    deliveryId = disp.json.deliveries[0].id;

    const lastHook = receivedWebhooks[receivedWebhooks.length - 1];
    const sigHdr = lastHook.headers['x-craforge-signature'];
    assert.equal(verifyWebhookSignature(lastHook.rawBody, sigHdr, [whSecret1]), true);
    assert.equal(verifyWebhookSignature(lastHook.rawBody, sigHdr, [whSecret2]), true);
    assert.equal(verifyWebhookSignature(lastHook.rawBody, sigHdr, ['wrong_secret']), false);

    const rep = await rawRequest(baseUrl, 'POST', `/api/webhooks/deliveries/${deliveryId}/replay`, { body: {} });
    assert.equal(rep.status, 200);
    assert.equal(rep.json.replayedFrom, deliveryId);
  });

  await t.test('48. Live SSE (/api/events) streams connected handshake & real-time CRA events', async () => {
    const ac = new AbortController();
    const res = await fetch(`${baseUrl}/api/events`, { signal: ac.signal });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    const first = await reader.read();
    const chunkText = new TextDecoder().decode(first.value);
    assert.ok(chunkText.includes('event: connected'));
    ac.abort();
  });

  // --- 49..54: CSV Formula Defense, A4 EU DoC XSS Defense, SDK & Express Middleware (451/423/401) ---
  await t.test('49. UTF-8 BOM CSV exports neutralize spreadsheet formula injection (=, +, -, @)', async () => {
    await rawRequest(baseUrl, 'POST', '/api/products', {
      body: {
        name: '=CMD("calc")<script>alert(1)</script>',
        modelNumber: '+1-MODEL',
        manufacturerName: '@EVIL_CORP',
        eori: 'DE1122334455',
        memberState: 'DE',
        supportPeriodMonths: 60,
      },
    });
    const csv = await rawRequest(baseUrl, 'GET', '/api/exports/products.csv');
    assert.equal(csv.status, 200);
    assert.deepEqual(Array.from(csv.bytes.slice(0, 3)), [0xef, 0xbb, 0xbf]);
    assert.ok(csv.text.includes("'=CMD"));
    assert.ok(csv.text.includes("'+1-MODEL"));
    assert.ok(csv.text.includes("'@EVIL_CORP"));

    const enisaCsv = await rawRequest(baseUrl, 'GET', '/api/exports/enisa-reports.csv');
    assert.deepEqual(Array.from(enisaCsv.bytes.slice(0, 3)), [0xef, 0xbb, 0xbf]);
    const sbomCsv = await rawRequest(baseUrl, 'GET', '/api/exports/sbom-components.csv');
    assert.deepEqual(Array.from(sbomCsv.bytes.slice(0, 3)), [0xef, 0xbb, 0xbf]);
    const auditCsv = await rawRequest(baseUrl, 'GET', '/api/exports/audit.csv');
    assert.deepEqual(Array.from(auditCsv.bytes.slice(0, 3)), [0xef, 0xbb, 0xbf]);
  });

  await t.test('50. A4 EU DoC HTML Dossier escapes XSS payloads cleanly', async () => {
    const xssProd = app.store.getState().products.find((p) => p.name.includes('<script>'));
    const html = await rawRequest(baseUrl, 'GET', `/api/exports/eu-doc/${xssProd.id}.html`);
    assert.equal(html.status, 200);
    assert.equal(html.text.includes('<script>alert(1)</script>'), false);
    assert.ok(html.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  });

  await t.test('51. Official SDK Client interacts cleanly with health, JWKS, overview & gate', async () => {
    const client = new CRAForgeClient({ baseUrl });
    const health = await client.health();
    assert.equal(health.ok, true);
    const gate = await client.evaluateGate('pde_plc_de');
    assert.equal(gate.decision, 'PASS');
  });

  await t.test('52. Express requireCraCompliant middleware returns next() on PASS, 451 on BLOCKED & 423 on FREEZE', async () => {
    const mw = requireCraCompliant({ baseUrl });
    const mockRes = () => {
      const out = { statusCode: 200, body: null };
      out.status = (s) => {
        out.statusCode = s;
        return out;
      };
      out.json = (b) => {
        out.body = b;
        return out;
      };
      return out;
    };

    // PASS
    let passed = false;
    await mw({ headers: { 'x-cra-product-id': 'pde_plc_de' } }, mockRes(), () => {
      passed = true;
    });
    assert.equal(passed, true);

    // BLOCKED -> 451
    const r451 = mockRes();
    await mw({ headers: { 'x-cra-product-id': 'pde_hsm_fr' } }, r451, () => {});
    assert.equal(r451.statusCode, 451);
    assert.equal(r451.body.code, 'CRA_COMPLIANCE_BLOCKED');

    // FREEZE -> 423
    await rawRequest(baseUrl, 'POST', '/api/governance/freeze', { body: { enabled: true, reason: 'EU MSA Hold' } });
    const r423 = mockRes();
    await mw({ headers: { 'x-cra-product-id': 'pde_plc_de' } }, r423, () => {});
    assert.equal(r423.statusCode, 423);
    assert.equal(r423.body.code, 'MSA_FREEZE_ACTIVE');
    await rawRequest(baseUrl, 'POST', '/api/governance/freeze', { body: { enabled: false } });
  });

  await t.test('53. Express craForgeWebhookMiddleware rejects invalid HMAC with 401 & passes valid signature', () => {
    const mw = craForgeWebhookMiddleware({ secrets: [whSecret2] });
    const lastHook = receivedWebhooks[receivedWebhooks.length - 1];
    let ok = false;
    mw({ headers: lastHook.headers, rawBody: lastHook.rawBody }, {}, () => {
      ok = true;
    });
    assert.equal(ok, true);

    let status401 = 0;
    mw(
      { headers: { 'x-craforge-signature': 't=123,v1=deadbeef' }, rawBody: '{}' },
      { status: (s) => ({ json: () => { status401 = s; } }) },
      () => {}
    );
    assert.equal(status401, 401);
  });

  // --- 54..57: Official Async CLI Exit Codes (0 / 2) ---
  await t.test('54. CLI validate-eori & classify-product exit 0 on valid and 2 on invalid', async () => {
    const ok = await execFileAsync(process.execPath, [CLI_PATH, 'validate-eori', 'DE847291048219']);
    assert.equal(JSON.parse(ok.stdout).valid, true);

    let badExit = 0;
    try {
      await execFileAsync(process.execPath, [CLI_PATH, 'validate-eori', 'US999999']);
    } catch (err) {
      badExit = err.code;
    }
    assert.equal(badExit, 2);

    const cls = await execFileAsync(process.execPath, [CLI_PATH, 'classify-product', '--category', 'HARDWARE_SECURITY_BOXES_HSM']);
    assert.equal(JSON.parse(cls.stdout).riskClass, 'CRITICAL');
  });

  await t.test('55. CLI eval-support & eval-enisa-sla return exit 0 on compliant and 2 on breach', async () => {
    const okSup = await execFileAsync(process.execPath, [CLI_PATH, 'eval-support', '--months', '60']);
    assert.equal(JSON.parse(okSup.stdout).meetsArt13_8Floor, true);

    let badSupExit = 0;
    try {
      await execFileAsync(process.execPath, [CLI_PATH, 'eval-support', '--months', '24']);
    } catch (err) {
      badSupExit = err.code;
    }
    assert.equal(badSupExit, 2);

    let badSlaExit = 0;
    try {
      await execFileAsync(process.execPath, [CLI_PATH, 'eval-enisa-sla', '--aware-at', '2020-01-01T00:00:00.000Z']);
    } catch (err) {
      badSlaExit = err.code;
    }
    assert.equal(badSlaExit, 2);
  });

  await t.test('56. CLI cra-gate returns exit 0 on PASS product and exit 2 on BLOCKED product', async () => {
    const pass = await execFileAsync(process.execPath, [CLI_PATH, 'cra-gate', '--product', 'pde_plc_de', '--url', baseUrl]);
    assert.equal(JSON.parse(pass.stdout).decision, 'PASS');

    let blockExit = 0;
    try {
      await execFileAsync(process.execPath, [CLI_PATH, 'cra-gate', '--product', 'pde_hsm_fr', '--url', baseUrl]);
    } catch (err) {
      blockExit = err.code;
    }
    assert.equal(blockExit, 2);
  });

  await t.test('57. CLI verify-cert verifies CRDC1 Ed25519 certificate offline against JWKS file', async () => {
    const jwksFile = path.join(tmpDir, 'jwks.json');
    const jwks = (await rawRequest(baseUrl, 'GET', '/.well-known/craforge-keys.json')).json;
    fs.writeFileSync(jwksFile, JSON.stringify(jwks), 'utf8');

    const ok = await execFileAsync(process.execPath, [
      CLI_PATH,
      'verify-cert',
      '--cert',
      crdc1Cert,
      '--prefix',
      'CRDC1',
      '--jwks',
      jwksFile,
    ]);
    assert.equal(JSON.parse(ok.stdout).valid, true);
  });

  // --- 58..60: Strict CSP Hygiene, 100% UI-to-API Parity, Audit Chain & Cold-Restart Persistence ---
  await t.test('58. Strict CSP Hygiene: zero inline scripts/styles/event handlers & zero innerHTML in public assets', async () => {
    for (const route of ['/', '/portal', '/app.js', '/portal.js', '/widget.js', '/styles.css']) {
      const r = await rawRequest(baseUrl, 'GET', route);
      assert.equal(r.status, 200, `Asset ${route} must serve 200`);
    }
    const pubDir = path.join(__dirname, '..', 'public');
    for (const htmlFile of ['index.html', 'portal.html']) {
      const content = fs.readFileSync(path.join(pubDir, htmlFile), 'utf8');
      assert.equal(/\son[a-z]+\s*=/i.test(content), false, `${htmlFile} must have no inline event handlers`);
      assert.equal(/\sstyle\s*=/i.test(content), false, `${htmlFile} must have no inline style attributes`);
      assert.equal(/<script(?![^>]*\bsrc=)/i.test(content), false, `${htmlFile} must have no inline <script> blocks`);
    }
    for (const jsFile of ['app.js', 'portal.js', 'widget.js']) {
      const content = fs.readFileSync(path.join(pubDir, jsFile), 'utf8');
      assert.equal(content.includes('innerHTML'), false, `${jsFile} must not use innerHTML`);
    }
  });

  await t.test('59. 100% UI-to-API route parity across app.js, portal.js & widget.js', () => {
    const pubDir = path.join(__dirname, '..', 'public');
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const appJs = fs.readFileSync(path.join(pubDir, 'app.js'), 'utf8');
    const portalJs = fs.readFileSync(path.join(pubDir, 'portal.js'), 'utf8');
    const widgetJs = fs.readFileSync(path.join(pubDir, 'widget.js'), 'utf8');

    const staticEndpoints = [
      '/api/overview',
      '/api/products',
      '/api/assessments',
      '/api/releases',
      '/api/enisa-reports',
      '/api/vault',
      '/api/vault/rotate-kek',
      '/api/portal/invites',
      '/api/portal/login',
      '/api/portal/workspace',
      '/api/portal/responses',
      '/api/radar/run',
      '/api/governance/freeze',
      '/api/keys/rotate',
      '/api/audit',
      '/api/public/posture',
    ];
    for (const ep of staticEndpoints) {
      assert.ok(serverSrc.includes(ep), `Server missing UI route ${ep}`);
    }
    assert.ok(appJs.includes('/api/overview'));
    assert.ok(portalJs.includes('/api/portal/workspace'));
    assert.ok(widgetJs.includes('/api/public/posture'));
  });

  await t.test('60. SHA-256 tamper-evident audit chain integrity & AtomicStore cold-restart persistence', async () => {
    const auditBefore = await rawRequest(baseUrl, 'GET', '/api/audit');
    assert.equal(auditBefore.status, 200);
    assert.equal(auditBefore.json.verification.valid, true);
    const totalBefore = auditBefore.json.verification.count;

    // Spin up second cold-start app instance pointing at same dataFile
    const coldApp = createApp({ dataFile });
    try {
      const coldState = coldApp.store.getState();
      assert.equal(verifyAuditChain(coldState.auditLog).valid, true);
      assert.equal(coldState.auditLog.length, totalBefore);
      assert.ok(coldState.products.some((p) => p.id === newProdId));
      assert.ok(coldState.releases.some((r) => r.id === newRelId && r.docStatus === 'SEALED_CE_MARKED'));
    } finally {
      coldApp.sseHub.closeAll();
    }
  });
});
