'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { execFile } = require('node:child_process');

const { createServer } = require('../src/server');
const {
  NIS2_SECTORS,
  ART21_MEASURES,
  validateMemberState,
  validateLei,
  makeValidLei,
  classifyNis2Entity,
  calculateArt34FineExposure,
  classifyIncidentSignificance,
  evaluateCsirtSla,
} = require('../src/nis2-engine');
const { verifyAuditChain } = require('../src/security');
const {
  NIS2ForgeClient,
  verifyCertificateOffline,
  verifyWebhookSignature,
  requireNis2Compliant,
  nis2ForgeWebhookMiddleware,
} = require('../sdk/index');

const KEY_ADMIN = 'nis2_adm_demo_001';
const KEY_CISO = 'nis2_ciso_demo_001';
const KEY_OFFICER = 'nis2_off_demo_001';
const KEY_SOC = 'nis2_soc_demo_001';
const KEY_DE_BSI = 'nis2_de_demo_001';
const KEY_AUDITOR = 'nis2_aud_demo_001';

const CLI_PATH = path.join(__dirname, '..', 'bin', 'nis2forge.js');

function reqJson(baseUrl, method, routePath, { apiKey, portalToken, body, rawBody } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(`${baseUrl}${routePath}`);
    const payload = rawBody !== undefined ? rawBody : (body !== undefined ? JSON.stringify(body) : null);
    const headers = {};
    if (apiKey) headers['X-API-Key'] = apiKey;
    if (portalToken) headers['X-Portal-Token'] = portalToken;
    if (payload !== null) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = Buffer.byteLength(payload);
    }
    const req = http.request(
      { hostname: u.hostname, port: u.port, path: u.pathname + u.search, method, headers },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const buf = Buffer.concat(chunks);
          const text = buf.toString('utf8');
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            json = null;
          }
          resolve({ status: res.statusCode, headers: res.headers, buf, text, json });
        });
      }
    );
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

function runCli(args) {
  return new Promise((resolve) => {
    execFile(process.execPath, [CLI_PATH, ...args], { encoding: 'utf8' }, (err, stdout, stderr) => {
      resolve({
        exitCode: err ? (err.code || 1) : 0,
        stdout: stdout || '',
        stderr: stderr || '',
      });
    });
  });
}

test('NIS2Forge — 60-Subtest EU NIS2 Directive (EU 2022/2555) Verification Suite', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nis2forge-test-'));
  const dataFile = path.join(tmpDir, 'state.json');

  const app = createServer({ dataFile, allowLoopbackWebhooks: true });
  const { url: baseUrl } = await app.listen(0, '127.0.0.1');

  let seEntityId = '';
  let seAssessmentId = '';
  let seAssessmentCert = '';
  let seDirectorId = '';
  let seResolutionId = '';
  let seIncidentId = '';
  let seSupplierId = '';
  let priorCertBeforeRotation = '';
  let jwksSnapshot = null;

  t.after(async () => {
    await app.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await t.test('01. ISO 17442 / ISO 7064 Mod-97-10 LEI validation accepts valid LEIs & rejects invalid checksums', () => {
    const valid = makeValidLei('529900NORDICGRID01');
    assert.equal(validateLei(valid).valid, true);
    const badCheck = `${valid.slice(0, 18)}${valid.slice(18) === '00' ? '01' : '00'}`;
    assert.equal(validateLei(badCheck).valid, false);
    assert.equal(validateLei('SHORT123').valid, false);
  });

  await t.test('02. EU-27 Member State validator accepts EU-27 codes & rejects non-EU codes', () => {
    assert.equal(validateMemberState('DE').valid, true);
    assert.equal(validateMemberState('fr').valid, true);
    assert.equal(validateMemberState('SE').valid, true);
    assert.equal(validateMemberState('US').valid, false);
    assert.equal(validateMemberState('GB').valid, false);
  });

  await t.test('03. Annex I/II 18-sector catalog & 10 Art. 21(2) measures match statutory structure', () => {
    const sectors = Object.values(NIS2_SECTORS);
    assert.equal(sectors.length, 18);
    assert.equal(sectors.filter((s) => s.annex === 'ANNEX_I').length, 11);
    assert.equal(sectors.filter((s) => s.annex === 'ANNEX_II').length, 7);
    assert.equal(ART21_MEASURES.length, 10);
  });

  await t.test('04. Size-cap classifier: Annex I Large -> ESSENTIAL, Medium -> IMPORTANT, Small -> OUT_OF_SCOPE', () => {
    const large = classifyNis2Entity({ sector: 'ENERGY', employees: 300 });
    assert.equal(large.classification, 'ESSENTIAL');
    assert.equal(large.supervisionRegime, 'EX_ANTE_AND_EX_POST_ART32');

    const med = classifyNis2Entity({ sector: 'ENERGY', employees: 80 });
    assert.equal(med.classification, 'IMPORTANT');
    assert.equal(med.supervisionRegime, 'EX_POST_ART33');

    const small = classifyNis2Entity({ sector: 'ENERGY', employees: 12, annualTurnoverEurCents: '200000000' });
    assert.equal(small.classification, 'OUT_OF_SCOPE');
  });

  await t.test('05. Annex II Large & Medium resolve to IMPORTANT (Art. 3(2)); Small -> OUT_OF_SCOPE', () => {
    const largeMfg = classifyNis2Entity({ sector: 'MANUFACTURING', employees: 500 });
    assert.equal(largeMfg.classification, 'IMPORTANT');
    const medFood = classifyNis2Entity({ sector: 'FOOD', employees: 60 });
    assert.equal(medFood.classification, 'IMPORTANT');
    const smallFood = classifyNis2Entity({ sector: 'FOOD', employees: 15 });
    assert.equal(smallFood.classification, 'OUT_OF_SCOPE');
  });

  await t.test('06. Size-independent Essential overrides (QTSP, TLD, DNS, Central Gov, CER, Sole Provider) apply to Small/Micro', () => {
    const qtsp = classifyNis2Entity({ sector: 'DIGITAL_INFRASTRUCTURE', subsector: 'QUALIFIED_TRUST_SERVICE_PROVIDER', employees: 8 });
    assert.equal(qtsp.classification, 'ESSENTIAL');
    assert.equal(qtsp.tspFastNotification24h, true);

    const dns = classifyNis2Entity({ sector: 'DIGITAL_INFRASTRUCTURE', subsector: 'DNS_SERVICE_PROVIDER', employees: 5 });
    assert.equal(dns.classification, 'ESSENTIAL');

    const sole = classifyNis2Entity({ sector: 'MANUFACTURING', employees: 10, isSoleProvider: true });
    assert.equal(sole.classification, 'ESSENTIAL');

    const cer = classifyNis2Entity({ sector: 'FOOD', employees: 10, isCriticalCer: true });
    assert.equal(cer.classification, 'ESSENTIAL');
  });

  await t.test('07. Public Telecom size split & Art. 4 DORA lex specialis for Banking/FMI', () => {
    const smallTelco = classifyNis2Entity({ sector: 'DIGITAL_INFRASTRUCTURE', subsector: 'PUBLIC_ELECTRONIC_COMMS', employees: 15 });
    assert.equal(smallTelco.classification, 'IMPORTANT');
    const medTelco = classifyNis2Entity({ sector: 'DIGITAL_INFRASTRUCTURE', subsector: 'PUBLIC_ELECTRONIC_COMMS', employees: 75 });
    assert.equal(medTelco.classification, 'ESSENTIAL');

    const bank = classifyNis2Entity({ sector: 'BANKING', employees: 500 });
    assert.equal(bank.classification, 'ESSENTIAL');
    assert.equal(bank.doraLexSpecialis, true);
  });

  await t.test('08. Art. 34 exact BigInt Fine Exposure computes max(10M EUR, 2.0%) & max(7M EUR, 1.4%)', () => {
    const essLow = calculateArt34FineExposure('ESSENTIAL', '10000000000'); // EUR 100M -> 2% = 2M < 10M floor
    assert.equal(essLow.maxFineEurCents, '1000000000');
    assert.equal(essLow.bindingDriver, 'FIXED_10M_EUR');

    const essHigh = calculateArt34FineExposure('ESSENTIAL', '80000000000'); // EUR 800M -> 2% = 16M > 10M
    assert.equal(essHigh.maxFineEurCents, '1600000000');
    assert.equal(essHigh.bindingDriver, 'TURNOVER_2_0_PCT');

    const impHigh = calculateArt34FineExposure('IMPORTANT', '70000000000'); // EUR 700M -> 1.4% = 9.8M > 7M
    assert.equal(impHigh.maxFineEurCents, '980000000');
    assert.equal(impHigh.bindingDriver, 'TURNOVER_1_4_PCT');
  });

  await t.test('09. Art. 23(3) & IR 2024/2690 Significance Classifier triggers on EUR 500k, >=60m downtime, >=1000 users & exfiltration', () => {
    const minor = classifyIncidentSignificance({ financialLossEurCents: '500000', serviceDowntimeMinutes: 10, affectedUsers: 5 });
    assert.equal(minor.significant, false);

    const major = classifyIncidentSignificance({ financialLossEurCents: '55000000', serviceDowntimeMinutes: 75, unauthorizedExfiltration: true });
    assert.equal(major.significant, true);
    assert.ok(major.triggeredCriteria.includes('IR_2024_2690_FINANCIAL_LOSS_THRESHOLD'));
    assert.ok(major.triggeredCriteria.includes('SERVICE_AVAILABILITY_DISRUPTION_GE_60M'));
    assert.ok(major.triggeredCriteria.includes('UNAUTHORIZED_DATA_EXFILTRATION'));
  });

  await t.test('10. Art. 23(4) CSIRT SLA Engine computes 24h/72h/30d (24h TSP) & overdue detection', () => {
    const aware = '2026-12-01T00:00:00.000Z';
    const onTime = evaluateCsirtSla({ awareAt: aware }, '2026-12-01T12:00:00.000Z');
    assert.equal(onTime.slaBreached, false);
    assert.equal(onTime.nextRequiredStage, 'EARLY_WARNING_24H');

    const overdue = evaluateCsirtSla({ awareAt: aware }, '2026-12-02T05:00:00.000Z');
    assert.equal(overdue.earlyOverdue, true);
    assert.equal(overdue.slaBreached, true);

    const tsp = evaluateCsirtSla({ awareAt: aware, tspFastNotification24h: true }, '2026-12-01T10:00:00.000Z');
    assert.equal(tsp.incidentNotificationDueAt, '2026-12-02T00:00:00.000Z');
  });

  await t.test('11. Health & Public Posture endpoints return valid telemetry & strict CSP security headers', async () => {
    const h = await reqJson(baseUrl, 'GET', '/api/health');
    assert.equal(h.status, 200);
    assert.equal(h.json.ok, true);
    assert.equal(h.json.product, 'NIS2Forge');
    assert.ok(h.headers['content-security-policy'].includes("script-src 'self'"));
    assert.equal(h.headers['x-frame-options'], 'DENY');

    const p = await reqJson(baseUrl, 'GET', '/api/public/posture');
    assert.equal(p.status, 200);
    assert.equal(p.json.sectorsSupported, 18);
    assert.equal(p.json.art21MeasuresCount, 10);
  });

  await t.test('12. Catalog & Classify-Preview endpoints expose all 18 sectors & live classification', async () => {
    const cat = await reqJson(baseUrl, 'GET', '/api/catalog', { apiKey: KEY_ADMIN });
    assert.equal(cat.status, 200);
    assert.equal(cat.json.sectors.length, 18);
    assert.equal(cat.json.art21Measures.length, 10);

    const prev = await reqJson(baseUrl, 'POST', '/api/classify-preview', {
      apiKey: KEY_ADMIN,
      body: { sector: 'ICT_SERVICE_MANAGEMENT', subsector: 'MSSP', employees: 280, annualTurnoverEurCents: '6000000000' },
    });
    assert.equal(prev.status, 200);
    assert.equal(prev.json.classification, 'ESSENTIAL');
    assert.equal(prev.json.art26OneStopShop, true);
  });

  await t.test('13. Seeded overview & NIS2 gates verify DE/NL PASS and FR BLOCKED', async () => {
    const ov = await reqJson(baseUrl, 'GET', '/api/overview', { apiKey: KEY_ADMIN });
    assert.equal(ov.status, 200);
    assert.equal(ov.json.kpis.totalEntities, 3);
    assert.equal(ov.json.kpis.passCount, 2);
    assert.equal(ov.json.kpis.blockedCount, 1);

    const deGate = await reqJson(baseUrl, 'GET', '/api/entities/ent_cloud_de/nis2-gate', { apiKey: KEY_ADMIN });
    assert.equal(deGate.json.decision, 'PASS');
    const nlGate = await reqJson(baseUrl, 'GET', '/api/entities/ent_mfg_nl/nis2-gate', { apiKey: KEY_ADMIN });
    assert.equal(nlGate.json.decision, 'PASS');
    const frGate = await reqJson(baseUrl, 'GET', '/api/entities/ent_health_fr/nis2-gate', { apiKey: KEY_ADMIN });
    assert.equal(frGate.json.decision, 'BLOCKED');
    assert.ok(frGate.json.blockers.includes('ART20_BOARD_TRAINING_EXPIRED'));
  });

  await t.test('14. Register new Essential Energy entity in SE with valid LEI & file Art. 27 registry', async () => {
    const created = await reqJson(baseUrl, 'POST', '/api/entities', {
      apiKey: KEY_CISO,
      body: {
        name: 'Nordic Grid Power AB',
        lei: makeValidLei('549300NORDICGRID04'),
        memberState: 'SE',
        sector: 'ENERGY',
        subsector: 'ELECTRICITY',
        employees: 340,
        annualTurnoverEurCents: '75000000000',
        balanceSheetEurCents: '52000000000',
      },
    });
    assert.equal(created.status, 201);
    seEntityId = created.json.entity.id;
    assert.equal(created.json.entity.classification, 'ESSENTIAL');
    assert.equal(created.json.entity.art27RegistryFiled, false);

    const filed = await reqJson(baseUrl, 'POST', `/api/entities/${seEntityId}/art27-registry`, {
      apiKey: KEY_OFFICER,
      body: { registryRef: 'MSB-NIS2-SE-2026-9901', ipRanges: ['192.0.2.0/24'] },
    });
    assert.equal(filed.status, 200);
    assert.equal(filed.json.entity.art27RegistryFiled, true);
  });

  await t.test('15. Invalid LEI, invalid Member State, or unknown sector rejected with 400', async () => {
    const badLei = await reqJson(baseUrl, 'POST', '/api/entities', {
      apiKey: KEY_CISO,
      body: { name: 'Bad LEI Corp', lei: '549300NORDICGRID0400', memberState: 'SE', sector: 'ENERGY', employees: 300 },
    });
    assert.equal(badLei.status, 400);
    assert.equal(badLei.json.code, 'INVALID_LEI');

    const badMs = await reqJson(baseUrl, 'POST', '/api/entities', {
      apiKey: KEY_CISO,
      body: { name: 'Non EU Corp', lei: makeValidLei('549300NONEUCORP005'), memberState: 'US', sector: 'ENERGY', employees: 300 },
    });
    assert.equal(badMs.status, 400);
    assert.equal(badMs.json.code, 'INVALID_MEMBER_STATE');
  });

  await t.test('16. Art. 21(2) assessment with failing measure cannot be verified (409)', async () => {
    const draft = await reqJson(baseUrl, 'POST', '/api/assessments', {
      apiKey: KEY_CISO,
      body: {
        entityId: seEntityId,
        cycleLabel: '2026-Q4',
        controls: { ART21_2_H: { status: 'FAIL', notes: 'Legacy TLS 1.1 on SCADA' } },
      },
    });
    assert.equal(draft.status, 201);
    seAssessmentId = draft.json.assessment.id;

    const failVer = await reqJson(baseUrl, 'POST', `/api/assessments/${seAssessmentId}/verify`, { apiKey: KEY_OFFICER });
    assert.equal(failVer.status, 409);
    assert.equal(failVer.json.code, 'ART21_CONTROLS_INCOMPLETE');
  });

  await t.test('17. Strict Dual-Control SoD blocks Art. 21 self-verification (403)', async () => {
    const patched = await reqJson(baseUrl, 'PATCH', `/api/assessments/${seAssessmentId}`, {
      apiKey: KEY_CISO,
      body: { controls: { ART21_2_H: { status: 'PASS', evidenceRef: 'TLS13-UPGRADE-DONE' } } },
    });
    assert.equal(patched.status, 200);
    assert.equal(patched.json.assessment.passedCount, 10);

    const selfVer = await reqJson(baseUrl, 'POST', `/api/assessments/${seAssessmentId}/verify`, { apiKey: KEY_CISO });
    assert.equal(selfVer.status, 403);
    assert.equal(selfVer.json.code, 'SOD_VIOLATION');
  });

  await t.test('18. Cross-actor Art. 21 verification seals offline-verifiable Ed25519 NI2A1 certificate', async () => {
    const ver = await reqJson(baseUrl, 'POST', `/api/assessments/${seAssessmentId}/verify`, { apiKey: KEY_OFFICER });
    assert.equal(ver.status, 200);
    seAssessmentCert = ver.json.certificate.certificate;
    priorCertBeforeRotation = seAssessmentCert;
    assert.ok(seAssessmentCert.startsWith('NI2A1.'));

    const jwksRes = await reqJson(baseUrl, 'GET', '/.well-known/nis2forge-keys.json');
    jwksSnapshot = jwksRes.json;
    const offline = verifyCertificateOffline(seAssessmentCert, 'NI2A1', jwksSnapshot);
    assert.equal(offline.valid, true);
    assert.equal(offline.payload.entityId, seEntityId);
  });

  await t.test('19. Verified Art. 21 assessment is immutable (PATCH & re-verify return 423)', async () => {
    const edit = await reqJson(baseUrl, 'PATCH', `/api/assessments/${seAssessmentId}`, {
      apiKey: KEY_CISO,
      body: { controls: { ART21_2_A: { status: 'FAIL' } } },
    });
    assert.equal(edit.status, 423);
    assert.equal(edit.json.code, 'ASSESSMENT_LOCKED');

    const reVer = await reqJson(baseUrl, 'POST', `/api/assessments/${seAssessmentId}/verify`, { apiKey: KEY_ADMIN });
    assert.equal(reVer.status, 423);
  });

  await t.test('20. Art. 20 Board Governance: resolution cannot certify while director training is expired (409)', async () => {
    const dirRes = await reqJson(baseUrl, 'POST', '/api/board/directors', {
      apiKey: KEY_OFFICER,
      body: {
        entityId: seEntityId,
        fullName: 'Astrid Lindholm',
        title: 'Managing Director',
        email: 'astrid@nordicgrid.se',
        lastTrainingCompletedAt: '2024-01-01T00:00:00.000Z',
      },
    });
    assert.equal(dirRes.status, 201);
    seDirectorId = dirRes.json.director.id;

    const br = await reqJson(baseUrl, 'POST', '/api/board/resolutions', {
      apiKey: KEY_CISO,
      body: { entityId: seEntityId, resolutionRef: 'BRD-SE-2026-01', approvedBudgetEurCents: '30000000' },
    });
    assert.equal(br.status, 201);
    seResolutionId = br.json.resolution.id;

    const blockedCert = await reqJson(baseUrl, 'POST', `/api/board/resolutions/${seResolutionId}/certify`, { apiKey: KEY_OFFICER });
    assert.equal(blockedCert.status, 409);
    assert.equal(blockedCert.json.code, 'ART20_BOARD_TRAINING_INCOMPLETE');
  });

  await t.test('21. Recording director training & cross-actor certification seals NI2B1 & posts balanced GL JE', async () => {
    const tr = await reqJson(baseUrl, 'POST', `/api/board/directors/${seDirectorId}/training`, {
      apiKey: KEY_OFFICER,
      body: { trainingCourseRef: 'MSB-ART20-2026' },
    });
    assert.equal(tr.status, 200);

    const selfCert = await reqJson(baseUrl, 'POST', `/api/board/resolutions/${seResolutionId}/certify`, { apiKey: KEY_CISO });
    assert.equal(selfCert.status, 403);
    assert.equal(selfCert.json.code, 'SOD_VIOLATION');

    const okCert = await reqJson(baseUrl, 'POST', `/api/board/resolutions/${seResolutionId}/certify`, { apiKey: KEY_OFFICER });
    assert.equal(okCert.status, 200);
    assert.ok(okCert.json.certificate.certificate.startsWith('NI2B1.'));
    assert.equal(okCert.json.journalEntry.balanced, true);
    assert.equal(okCert.json.journalEntry.totalDebitEurCents, '30000000');
    assert.equal(okCert.json.journalEntry.totalCreditEurCents, '30000000');
  });

  await t.test('22. Certified Art. 20 board resolution is immutable (423)', async () => {
    const again = await reqJson(baseUrl, 'POST', `/api/board/resolutions/${seResolutionId}/certify`, { apiKey: KEY_ADMIN });
    assert.equal(again.status, 423);
    assert.equal(again.json.code, 'RESOLUTION_LOCKED');
  });

  await t.test('23. Art. 23 CSIRT Incident stage order blocks skipping 24h Early Warning (409)', async () => {
    const inc = await reqJson(baseUrl, 'POST', '/api/incidents', {
      apiKey: KEY_SOC,
      body: {
        entityId: seEntityId,
        title: 'Substation Telemetry Intrusion',
        vector: 'SUPPLY_CHAIN_COMPROMISE',
        financialLossEurCents: '65000000',
        serviceDowntimeMinutes: 95,
        affectedUsers: 2200,
        maliciousSuspected: true,
        crossBorderImpact: true,
        iocs: ['198.51.100.44', 'sha256:00112233aabbccdd'],
      },
    });
    assert.equal(inc.status, 201);
    seIncidentId = inc.json.incident.id;
    assert.equal(inc.json.incident.significant, true);

    const skip = await reqJson(baseUrl, 'POST', `/api/incidents/${seIncidentId}/stage`, {
      apiKey: KEY_SOC,
      body: { stage: 'INCIDENT_NOTIFICATION' },
    });
    assert.equal(skip.status, 409);
    assert.equal(skip.json.code, 'STAGE_ORDER_VIOLATION');
  });

  await t.test('24. Art. 23 CSIRT Incident stage order blocks skipping 72h Notification before 30d Final Report (409)', async () => {
    const ew = await reqJson(baseUrl, 'POST', `/api/incidents/${seIncidentId}/stage`, {
      apiKey: KEY_SOC,
      body: { stage: 'EARLY_WARNING' },
    });
    assert.equal(ew.status, 200);

    const skipFinal = await reqJson(baseUrl, 'POST', `/api/incidents/${seIncidentId}/stage`, {
      apiKey: KEY_SOC,
      body: { stage: 'FINAL_REPORT' },
    });
    assert.equal(skipFinal.status, 409);
    assert.equal(skipFinal.json.code, 'STAGE_ORDER_VIOLATION');
  });

  await t.test('25. Art. 23 CSIRT closure blocked when required Service Recipient Advisory is missing (409)', async () => {
    await reqJson(baseUrl, 'POST', `/api/incidents/${seIncidentId}/stage`, {
      apiKey: KEY_SOC,
      body: { stage: 'INCIDENT_NOTIFICATION' },
    });
    await reqJson(baseUrl, 'POST', `/api/incidents/${seIncidentId}/stage`, {
      apiKey: KEY_SOC,
      body: { stage: 'INTERMEDIATE_REPORT', notes: 'Containment verified' },
    });
    await reqJson(baseUrl, 'POST', `/api/incidents/${seIncidentId}/stage`, {
      apiKey: KEY_SOC,
      body: { stage: 'FINAL_REPORT' },
    });

    const missAdv = await reqJson(baseUrl, 'POST', `/api/incidents/${seIncidentId}/certify`, { apiKey: KEY_OFFICER });
    assert.equal(missAdv.status, 409);
    assert.equal(missAdv.json.code, 'RECIPIENT_ADVISORY_MISSING');
  });

  await t.test('26. Art. 23 CSIRT self-certification blocked (403); cross-actor seals NI2I1 cert', async () => {
    await reqJson(baseUrl, 'POST', `/api/incidents/${seIncidentId}/stage`, {
      apiKey: KEY_SOC,
      body: { stage: 'RECIPIENT_ADVISORY' },
    });

    const selfClose = await reqJson(baseUrl, 'POST', `/api/incidents/${seIncidentId}/certify`, { apiKey: KEY_SOC });
    assert.equal(selfClose.status, 403);

    const closed = await reqJson(baseUrl, 'POST', `/api/incidents/${seIncidentId}/certify`, { apiKey: KEY_OFFICER });
    assert.equal(closed.status, 200);
    assert.ok(closed.json.certificate.certificate.startsWith('NI2I1.'));
    assert.equal(verifyCertificateOffline(closed.json.certificate.certificate, 'NI2I1', jwksSnapshot).valid, true);
  });

  await t.test('27. Closed Art. 23 incident is immutable (stage & re-certify return 423)', async () => {
    const st = await reqJson(baseUrl, 'POST', `/api/incidents/${seIncidentId}/stage`, {
      apiKey: KEY_SOC,
      body: { stage: 'INTERMEDIATE_REPORT' },
    });
    assert.equal(st.status, 423);
    const re = await reqJson(baseUrl, 'POST', `/api/incidents/${seIncidentId}/certify`, { apiKey: KEY_ADMIN });
    assert.equal(re.status, 423);
  });

  await t.test('28. Art. 23 CSIRT XML export emits structured EU NIS2 XML with IoCs & Ed25519 cert', async () => {
    const xmlRes = await reqJson(baseUrl, 'GET', `/api/incidents/${seIncidentId}/xml`, { apiKey: KEY_ADMIN });
    assert.equal(xmlRes.status, 200);
    assert.ok(xmlRes.headers['content-type'].includes('application/xml'));
    assert.ok(xmlRes.text.includes('<NIS2CsirtIncidentReport'));
    assert.ok(xmlRes.text.includes('CERT-SE'));
    assert.ok(xmlRes.text.includes('198.51.100.44'));
    assert.ok(xmlRes.text.includes('NI2I1.'));
  });

  await t.test('29. Art. 21(2)(d) critical supplier missing SLAs blocks SE entity NIS2 Gate', async () => {
    const sup = await reqJson(baseUrl, 'POST', '/api/suppliers', {
      apiKey: KEY_OFFICER,
      body: {
        entityId: seEntityId,
        name: 'Baltic Telemetry Cloud AB',
        serviceCategory: 'CLOUD_SCADA',
        criticality: 'CRITICAL',
        hasSecuritySlaClause: false,
        hasIncidentNotify24hClause: false,
        reviewStatus: 'PENDING',
      },
    });
    assert.equal(sup.status, 201);
    seSupplierId = sup.json.supplier.id;

    const gate = await reqJson(baseUrl, 'GET', `/api/entities/${seEntityId}/nis2-gate`, { apiKey: KEY_ADMIN });
    assert.equal(gate.json.decision, 'BLOCKED');
    assert.ok(gate.json.blockers.some((b) => b.includes('CRITICAL_SUPPLIER_MISSING_ART21_SLA')));
  });

  await t.test('30. Verifying supplier SLAs clears SE entity NIS2 Gate to PASS', async () => {
    const upd = await reqJson(baseUrl, 'PATCH', `/api/suppliers/${seSupplierId}`, {
      apiKey: KEY_OFFICER,
      body: {
        hasSecuritySlaClause: true,
        hasIncidentNotify24hClause: true,
        iso27001OrSoc2Verified: true,
        reviewStatus: 'VERIFIED',
      },
    });
    assert.equal(upd.status, 200);
    assert.equal(upd.json.supplier.risk.blockers.length, 0);

    const gate = await reqJson(baseUrl, 'GET', `/api/entities/${seEntityId}/nis2-gate`, { apiKey: KEY_ADMIN });
    assert.equal(gate.json.decision, 'PASS');
  });

  await t.test('31. Double-entry GL Journal Entries strictly maintain Debits === Credits invariant', async () => {
    const jeRes = await reqJson(baseUrl, 'GET', '/api/ledger/journal-entries', { apiKey: KEY_ADMIN });
    assert.equal(jeRes.status, 200);
    assert.ok(jeRes.json.journalEntries.length >= 4);
    for (const je of jeRes.json.journalEntries) {
      assert.equal(je.balanced, true);
      assert.equal(je.totalDebitEurCents, je.totalCreditEurCents);
    }
  });

  await t.test('32. Non-Waivable Statutory Guard blocks all 4 statutory prohibitions with 403', async () => {
    const forbidden = [
      'ART23_24H_CSIRT_EARLY_WARNING',
      'ART20_BOARD_TRAINING_AND_LIABILITY',
      'ART21_MFA_AND_ENCRYPTION_CORE',
      'ART27_NATIONAL_REGISTRY_FILING',
    ];
    for (const wt of forbidden) {
      const r = await reqJson(baseUrl, 'POST', '/api/waivers', {
        apiKey: KEY_CISO,
        body: { entityId: seEntityId, waiverType: wt },
      });
      assert.equal(r.status, 403);
      assert.equal(r.json.code, 'NON_WAIVABLE_STATUTORY_PROHIBITION');
    }
  });

  await t.test('33. Allowed compensating waiver enforces Dual-Control SoD (403) & seals NI2W1 cert', async () => {
    const reqWav = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: KEY_SOC,
      body: { entityId: seEntityId, waiverType: 'LEGACY_OT_SEGMENTATION_COMPENSATING', durationDays: 45 },
    });
    assert.equal(reqWav.status, 201);
    const wavId = reqWav.json.waiver.id;

    const selfApp = await reqJson(baseUrl, 'POST', `/api/waivers/${wavId}/approve`, { apiKey: KEY_SOC });
    assert.equal(selfApp.status, 403);

    const appWav = await reqJson(baseUrl, 'POST', `/api/waivers/${wavId}/approve`, { apiKey: KEY_CISO });
    assert.equal(appWav.status, 200);
    assert.ok(appWav.json.certificate.certificate.startsWith('NI2W1.'));
    assert.equal(verifyCertificateOffline(appWav.json.certificate.certificate, 'NI2W1', jwksSnapshot).valid, true);
  });

  await t.test('34. NCA Supervisory Freeze (DE) blocks DE mutations (423) & flips DE gate to FREEZE, then clears', async () => {
    const on = await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: KEY_CISO,
      body: { scope: 'DE', active: true, reason: 'BSI On-Site Audit Freeze' },
    });
    assert.equal(on.status, 200);

    const gate = await reqJson(baseUrl, 'GET', '/api/entities/ent_cloud_de/nis2-gate', { apiKey: KEY_ADMIN });
    assert.equal(gate.json.decision, 'FREEZE');
    assert.equal(gate.json.httpStatus, 423);

    const blockedMut = await reqJson(baseUrl, 'POST', '/api/assessments', {
      apiKey: KEY_CISO,
      body: { entityId: 'ent_cloud_de' },
    });
    assert.equal(blockedMut.status, 423);

    await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: KEY_CISO,
      body: { scope: 'DE', active: false, reason: 'BSI Audit Completed' },
    });
    const restored = await reqJson(baseUrl, 'GET', '/api/entities/ent_cloud_de/nis2-gate', { apiKey: KEY_ADMIN });
    assert.equal(restored.json.decision, 'PASS');
  });

  await t.test('35. Posture Radar issues offline-verifiable NI2P1 cert & enforces 24h cooldown (429)', async () => {
    const r1 = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: KEY_CISO });
    assert.equal(r1.status, 200);
    assert.ok(r1.json.certificate.certificate.startsWith('NI2P1.'));
    assert.equal(verifyCertificateOffline(r1.json.certificate.certificate, 'NI2P1', jwksSnapshot).valid, true);

    const r2 = await reqJson(baseUrl, 'POST', '/api/radar/run', { apiKey: KEY_CISO });
    assert.equal(r2.status, 429);
    assert.equal(r2.json.code, 'RADAR_COOLDOWN_ACTIVE');
  });

  let testVaultDocId = '';
  await t.test('36. 7-Year AES-256-GCM AAD Vault encrypts, decrypts & survives KEK rotation', async () => {
    const secretText = 'CONFIDENTIAL_SCADA_NETWORK_TOPOLOGY_2026';
    const stored = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: KEY_CISO,
      body: { entityId: seEntityId, memberState: 'SE', docType: 'ART21_ARCHITECTURE', title: 'SCADA Topology', content: secretText },
    });
    assert.equal(stored.status, 201);
    testVaultDocId = stored.json.document.id;
    assert.equal(stored.json.document.retentionYears, 7);

    const rot = await reqJson(baseUrl, 'POST', '/api/vault/rotate-kek', { apiKey: KEY_CISO });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.kekVersion, 2);

    const dec = await reqJson(baseUrl, 'GET', `/api/vault/${testVaultDocId}/decrypt`, { apiKey: KEY_CISO });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.document.content, secretText);
  });

  await t.test('37. Vault tamper detection returns 422 VAULT_TAMPER_DETECTED on ciphertext mutation', async () => {
    const stored = await reqJson(baseUrl, 'POST', '/api/vault', {
      apiKey: KEY_CISO,
      body: { entityId: seEntityId, memberState: 'SE', title: 'Tamper Probe', content: 'ORIGINAL_PAYLOAD' },
    });
    const tamperId = stored.json.document.id;
    const rawDoc = app.store.getState().vault.documents.find((d) => d.id === tamperId);
    rawDoc.ciphertext = (rawDoc.ciphertext[0] === 'a' ? 'b' : 'a') + rawDoc.ciphertext.slice(1);

    const dec = await reqJson(baseUrl, 'GET', `/api/vault/${tamperId}/decrypt`, { apiKey: KEY_CISO });
    assert.equal(dec.status, 422);
    assert.equal(dec.json.code, 'VAULT_TAMPER_DETECTED');
  });

  await t.test('38. Vault Legal Hold blocks shredding (409); releasing hold enables crypto-shred (410)', async () => {
    await reqJson(baseUrl, 'POST', `/api/vault/${testVaultDocId}/legal-hold`, {
      apiKey: KEY_CISO,
      body: { enabled: true, reason: 'MSB Supervisory Inquiry' },
    });
    const blocked = await reqJson(baseUrl, 'POST', `/api/vault/${testVaultDocId}/shred`, { apiKey: KEY_CISO });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.json.code, 'LEGAL_HOLD_ACTIVE');

    await reqJson(baseUrl, 'POST', `/api/vault/${testVaultDocId}/legal-hold`, {
      apiKey: KEY_CISO,
      body: { enabled: false },
    });
    const shredded = await reqJson(baseUrl, 'POST', `/api/vault/${testVaultDocId}/shred`, { apiKey: KEY_CISO });
    assert.equal(shredded.status, 200);
    assert.equal(shredded.json.document.status, 'SHREDDED');

    const gone = await reqJson(baseUrl, 'GET', `/api/vault/${testVaultDocId}/decrypt`, { apiKey: KEY_CISO });
    assert.equal(gone.status, 410);
  });

  await t.test('39. Zero-Leakage External Portal (DIRECT_SUPPLIER): strips internalNotes/fineExposure & blocks cross-entity access (403)', async () => {
    const auth = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
      body: { inviteId: 'inv_supplier_fr', pin: 'SUP-2026-FR' },
    });
    assert.equal(auth.status, 200);
    assert.ok(auth.json.token.startsWith('NI2X1.'));

    const ws = await reqJson(baseUrl, 'GET', '/api/portal/workspace', { portalToken: auth.json.token });
    assert.equal(ws.status, 200);
    assert.equal(ws.json.entity.internalNotes, undefined);
    assert.equal(ws.json.entity.fineExposure, undefined);
    assert.equal(ws.json.suppliers.length, 1);

    const cross = await reqJson(baseUrl, 'POST', '/api/portal/supplier-attest', {
      portalToken: auth.json.token,
      body: { supplierId: seSupplierId },
    });
    assert.equal(cross.status, 403);
    assert.equal(cross.json.code, 'PORTAL_SCOPE_VIOLATION');

    const okAttest = await reqJson(baseUrl, 'POST', '/api/portal/supplier-attest', {
      portalToken: auth.json.token,
      body: { hasSecuritySlaClause: true, hasIncidentNotify24hClause: true, iso27001OrSoc2Verified: true },
    });
    assert.equal(okAttest.status, 200);
    assert.equal(okAttest.json.supplier.reviewStatus, 'VERIFIED');
  });

  await t.test('40. External Portal (CSIRT_NCA & BOARD_DIRECTOR) + instant JTI revocation (401)', async () => {
    const csirtAuth = await reqJson(baseUrl, 'POST', '/api/portal/auth', {
      body: { inviteId: 'inv_csirt_de', pin: 'BSI-2026-DE' },
    });
    assert.equal(csirtAuth.status, 200);
    const csirtWs = await reqJson(baseUrl, 'GET', '/api/portal/workspace', { portalToken: csirtAuth.json.token });
    assert.equal(csirtWs.status, 200);
    assert.equal(csirtWs.json.partnerRole, 'CSIRT_NCA');

    const rev = await reqJson(baseUrl, 'POST', '/api/portal/revoke', {
      apiKey: KEY_CISO,
      body: { jti: csirtAuth.json.jti },
    });
    assert.equal(rev.status, 200);

    const afterRev = await reqJson(baseUrl, 'GET', '/api/portal/workspace', { portalToken: csirtAuth.json.token });
    assert.equal(afterRev.status, 401);
    assert.equal(afterRev.json.code, 'PORTAL_TOKEN_REVOKED');
  });

  await t.test('41. 6-Role Member-State RBAC isolates DE_BSI_LIAISON to DE only across APIs & CSV exports', async () => {
    const ents = await reqJson(baseUrl, 'GET', '/api/entities', { apiKey: KEY_DE_BSI });
    assert.equal(ents.status, 200);
    assert.ok(ents.json.entities.length >= 1);
    assert.ok(ents.json.entities.every((e) => e.memberState === 'DE'));

    const frGate = await reqJson(baseUrl, 'GET', '/api/entities/ent_health_fr/nis2-gate', { apiKey: KEY_DE_BSI });
    assert.equal(frGate.status, 403);

    const csv = await reqJson(baseUrl, 'GET', '/api/exports/entities.csv', { apiKey: KEY_DE_BSI });
    assert.equal(csv.status, 200);
    assert.ok(csv.text.includes('ent_cloud_de'));
    assert.ok(!csv.text.includes('ent_health_fr'));
  });

  await t.test('42. AUDITOR role is strictly read-only (403 RBAC_FORBIDDEN on mutations)', async () => {
    const read = await reqJson(baseUrl, 'GET', '/api/overview', { apiKey: KEY_AUDITOR });
    assert.equal(read.status, 200);
    const write = await reqJson(baseUrl, 'POST', '/api/entities', {
      apiKey: KEY_AUDITOR,
      body: { name: 'Blocked Write', lei: makeValidLei('549300AUDITORBLK06'), memberState: 'DE', sector: 'ENERGY', employees: 300 },
    });
    assert.equal(write.status, 403);
    assert.equal(write.json.code, 'RBAC_FORBIDDEN');
  });

  await t.test('43. Prototype pollution payloads (__proto__, constructor) are blocked with 400', async () => {
    const protoRes = await reqJson(baseUrl, 'POST', '/api/classify-preview', {
      apiKey: KEY_ADMIN,
      rawBody: '{"sector":"ENERGY","__proto__":{"polluted":true}}',
    });
    assert.equal(protoRes.status, 400);
    assert.equal(protoRes.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');

    const ctorRes = await reqJson(baseUrl, 'POST', '/api/classify-preview', {
      apiKey: KEY_ADMIN,
      rawBody: '{"sector":"ENERGY","constructor":{"prototype":{"x":1}}}',
    });
    assert.equal(ctorRes.status, 400);
    assert.equal(ctorRes.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
  });

  await t.test('44. Dual-Key Ed25519 JWKS rotation preserves offline verification of prior & new certs', async () => {
    const rot = await reqJson(baseUrl, 'POST', '/api/keys/rotate', { apiKey: KEY_CISO });
    assert.equal(rot.status, 200);
    assert.equal(rot.json.totalKeys, 2);

    const newJwks = rot.json.jwks;
    assert.equal(verifyCertificateOffline(priorCertBeforeRotation, 'NI2A1', newJwks).valid, true);

    const wav = await reqJson(baseUrl, 'POST', '/api/waivers', {
      apiKey: KEY_SOC,
      body: { entityId: seEntityId, waiverType: 'CRYPTO_MIGRATION_BRIDGE', durationDays: 20 },
    });
    const appW = await reqJson(baseUrl, 'POST', `/api/waivers/${wav.json.waiver.id}/approve`, { apiKey: KEY_CISO });
    assert.equal(appW.json.certificate.kid, rot.json.activeKid);
    assert.equal(verifyCertificateOffline(appW.json.certificate.certificate, 'NI2W1', newJwks).valid, true);
  });

  await t.test('45. Tampered Ed25519 certificate fails offline & API verification', async () => {
    const parts = seAssessmentCert.split('.');
    const tampered = `${parts[0]}.${parts[1]}.${parts[2].slice(0, -4)}AAAA`;
    assert.equal(verifyCertificateOffline(tampered, 'NI2A1', jwksSnapshot).valid, false);
    const apiRes = await reqJson(baseUrl, 'POST', '/api/certs/verify', {
      body: { certificate: tampered, expectedPrefix: 'NI2A1' },
    });
    assert.equal(apiRes.status, 400);
    assert.equal(apiRes.json.valid, false);
  });

  await t.test('46. SSRF defense blocks file://, gopher://, metadata IP, private IPv4/IPv6 & obfuscated IPv4', async () => {
    const blockedUrls = [
      'file:///etc/passwd',
      'gopher://127.0.0.1:70/_',
      'http://169.254.169.254/latest/meta-data/',
      'http://10.0.0.1/hook',
      'http://[::ffff:127.0.0.1]/hook',
      'http://2130706433/hook',
      'http://0x7f.0.0.1/hook',
      'http://user:pass@example.com/hook',
    ];
    for (const badUrl of blockedUrls) {
      const r = await reqJson(baseUrl, 'POST', '/api/webhooks', {
        apiKey: KEY_CISO,
        body: { name: 'SSRF Probe', url: badUrl },
      });
      assert.equal(r.status, 400, `Expected 400 for ${badUrl}`);
    }
  });

  await t.test('47. Live HMAC webhook delivery, secret rotation (dual v1 + v1_prev) & replay', async () => {
    const received = [];
    const sink = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        received.push({ headers: req.headers, rawBody: Buffer.concat(chunks).toString('utf8') });
        res.writeHead(200);
        res.end('ok');
      });
    });
    await new Promise((resolve) => sink.listen(0, '127.0.0.1', resolve));
    const sinkUrl = `http://127.0.0.1:${sink.address().port}/hook`;

    try {
      const reg = await reqJson(baseUrl, 'POST', '/api/webhooks', {
        apiKey: KEY_CISO,
        body: { name: 'Test SIEM Hook', url: sinkUrl, events: ['*'] },
      });
      assert.equal(reg.status, 201);
      const whId = reg.json.webhook.id;
      const oldSecret = reg.json.webhook.secret;

      const rot = await reqJson(baseUrl, 'POST', `/api/webhooks/${whId}/rotate-secret`, {
        apiKey: KEY_CISO,
        body: { graceSeconds: 3600 },
      });
      assert.equal(rot.status, 200);
      const newSecret = rot.json.secret;

      await reqJson(baseUrl, 'POST', '/api/entities', {
        apiKey: KEY_CISO,
        body: {
          name: 'Webhook Trigger BV',
          lei: makeValidLei('724500WHKTRIGGER07'),
          memberState: 'NL',
          sector: 'TRANSPORT',
          employees: 90,
        },
      });

      assert.ok(received.length >= 1);
      const last = received[received.length - 1];
      const sigHeader = last.headers['x-nis2forge-signature'];
      assert.ok(sigHeader.includes('v1='));
      assert.ok(sigHeader.includes('v1_prev='));
      assert.equal(verifyWebhookSignature(last.rawBody, sigHeader, newSecret).valid, true);
      assert.equal(verifyWebhookSignature(last.rawBody, sigHeader, oldSecret).valid, true);

      const whList = await reqJson(baseUrl, 'GET', '/api/webhooks', { apiKey: KEY_CISO });
      const delId = whList.json.deliveries[whList.json.deliveries.length - 1].id;
      const rep = await reqJson(baseUrl, 'POST', `/api/webhooks/deliveries/${delId}/replay`, { apiKey: KEY_CISO });
      assert.equal(rep.status, 200);
      assert.equal(rep.json.delivery.ok, true);
    } finally {
      sink.close();
    }
  });

  await t.test('48. Live SSE (/api/events) streams connected handshake & real-time NIS2 events', async () => {
    const receivedChunks = [];
    const sseReq = await new Promise((resolve, reject) => {
      const u = new URL(`${baseUrl}/api/events`);
      const req = http.get(
        { hostname: u.hostname, port: u.port, path: u.pathname, headers: { 'X-API-Key': KEY_ADMIN } },
        (res) => {
          res.on('data', (chunk) => {
            receivedChunks.push(chunk.toString('utf8'));
            if (receivedChunks.join('').includes('event: connected')) {
              resolve({ req, res });
            }
          });
        }
      );
      req.on('error', reject);
    });
    assert.ok(receivedChunks.join('').includes('event: connected'));
    sseReq.req.destroy();
  });

  await t.test('49. Raw UTF-8 BOM CSV exports neutralize spreadsheet formula injection (=, +, -, @)', async () => {
    await reqJson(baseUrl, 'POST', '/api/entities', {
      apiKey: KEY_CISO,
      body: {
        name: '=CMD("calc") Formula Corp',
        lei: makeValidLei('529900FORMULACRP08'),
        memberState: 'DE',
        sector: 'RESEARCH',
        employees: 100,
      },
    });
    const csvRes = await reqJson(baseUrl, 'GET', '/api/exports/entities.csv', { apiKey: KEY_ADMIN });
    assert.equal(csvRes.status, 200);
    assert.equal(csvRes.buf[0], 0xef);
    assert.equal(csvRes.buf[1], 0xbb);
    assert.equal(csvRes.buf[2], 0xbf);
    assert.ok(csvRes.text.includes("'=CMD"));
  });

  await t.test('50. Printable A4 NCA Dossier HTML escapes XSS payloads & Prometheus /metrics + Forensic Bundle work', async () => {
    const xssEnt = await reqJson(baseUrl, 'POST', '/api/entities', {
      apiKey: KEY_CISO,
      body: {
        name: '<script>alert(1)</script> Safe Corp',
        lei: makeValidLei('529900XSSSAFECOR09'),
        memberState: 'AT',
        sector: 'SPACE',
        employees: 80,
      },
    });
    const htmlRes = await reqJson(baseUrl, 'GET', `/api/entities/${xssEnt.json.entity.id}/dossier.html`, { apiKey: KEY_ADMIN });
    assert.equal(htmlRes.status, 200);
    assert.ok(!htmlRes.text.includes('<script>alert(1)</script>'));
    assert.ok(htmlRes.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));

    const met = await reqJson(baseUrl, 'GET', '/metrics');
    assert.equal(met.status, 200);
    assert.ok(met.text.includes('nis2forge_entities_total'));

    const bun = await reqJson(baseUrl, 'GET', '/api/exports/forensic-bundle.json', { apiKey: KEY_ADMIN });
    assert.equal(bun.status, 200);
    assert.equal(bun.json.auditChainVerification.valid, true);
  });

  await t.test('51. Official SDK Client interacts cleanly with health, JWKS, overview & NIS2 gate', async () => {
    const client = new NIS2ForgeClient({ baseUrl, apiKey: KEY_ADMIN });
    const h = await client.getHealth();
    assert.equal(h.ok, true);
    const jwks = await client.getJwks();
    assert.ok(jwks.keys.length >= 2);
    const gate = await client.getNis2Gate('ent_cloud_de');
    assert.equal(gate.decision, 'PASS');
  });

  await t.test('52. Express requireNis2Compliant middleware calls next() on PASS, 451 on BLOCKED & 423 on FREEZE', async () => {
    const client = new NIS2ForgeClient({ baseUrl, apiKey: KEY_ADMIN });
    const mw = requireNis2Compliant({ client });

    function makeMockRes() {
      return {
        statusCode: 200,
        body: null,
        status(s) { this.statusCode = s; return this; },
        json(b) { this.body = b; return this; },
      };
    }

    let nextCalled = false;
    await mw({ params: { entityId: 'ent_cloud_de' } }, makeMockRes(), () => { nextCalled = true; });
    assert.equal(nextCalled, true);

    const res451 = makeMockRes();
    await mw({ params: { entityId: 'ent_health_fr' } }, res451, () => {});
    assert.equal(res451.statusCode, 451);

    await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: KEY_CISO,
      body: { scope: 'NL', active: true, reason: 'NCSC Freeze' },
    });
    const res423 = makeMockRes();
    await mw({ params: { entityId: 'ent_mfg_nl' } }, res423, () => {});
    assert.equal(res423.statusCode, 423);
    await reqJson(baseUrl, 'POST', '/api/governance/freeze', {
      apiKey: KEY_CISO,
      body: { scope: 'NL', active: false, reason: 'Cleared' },
    });
  });

  await t.test('53. Express nis2ForgeWebhookMiddleware rejects invalid HMAC with 401 & passes valid signature', () => {
    const secret = 'whsec_test_nis2_secret';
    const mw = nis2ForgeWebhookMiddleware({ secrets: [secret] });
    const rawBody = JSON.stringify({ event: 'incident.opened', data: { id: 'inc_1' } });
    const ts = String(Math.floor(Date.now() / 1000));
    const sig = require('node:crypto').createHmac('sha256', secret).update(`${ts}.${rawBody}`).digest('hex');

    let statusOut = 200;
    const mockRes = { status(s) { statusOut = s; return this; }, json() { return this; } };
    mw({ headers: { 'x-nis2forge-signature': `t=${ts},v1=deadbeef` }, rawBody }, mockRes, () => {});
    assert.equal(statusOut, 401);

    let passed = false;
    mw({ headers: { 'x-nis2forge-signature': `t=${ts},v1=${sig}` }, rawBody }, mockRes, () => { passed = true; });
    assert.equal(passed, true);
  });

  await t.test('54. CLI validate-lei & classify-entity exit 0 on valid and 2 on invalid', async () => {
    const okLei = await runCli(['validate-lei', makeValidLei('549300CLIVALID0010')]);
    assert.equal(okLei.exitCode, 0);
    const badLei = await runCli(['validate-lei', 'INVALID_LEI']);
    assert.equal(badLei.exitCode, 2);

    const okCls = await runCli(['classify-entity', '--sector', 'ENERGY', '--employees', '300']);
    assert.equal(okCls.exitCode, 0);
    assert.equal(JSON.parse(okCls.stdout).classification, 'ESSENTIAL');

    const badCls = await runCli(['classify-entity', '--sector', 'NON_EXISTENT']);
    assert.equal(badCls.exitCode, 2);
  });

  await t.test('55. CLI eval-incident-sla returns exit 0 on compliant and 2 on SLA breach', async () => {
    const okSla = await runCli(['eval-incident-sla', '--aware-at', '2026-12-01T00:00:00.000Z', '--now', '2026-12-01T10:00:00.000Z']);
    assert.equal(okSla.exitCode, 0);

    const breachSla = await runCli(['eval-incident-sla', '--aware-at', '2026-12-01T00:00:00.000Z', '--now', '2026-12-03T10:00:00.000Z']);
    assert.equal(breachSla.exitCode, 2);
  });

  await t.test('56. CLI nis2-gate returns exit 0 on PASS entity and exit 2 on BLOCKED entity', async () => {
    const pass = await runCli(['nis2-gate', '--entity', 'ent_cloud_de', '--url', baseUrl]);
    assert.equal(pass.exitCode, 0);
    const blocked = await runCli(['nis2-gate', '--entity', 'ent_health_fr', '--url', baseUrl]);
    assert.equal(blocked.exitCode, 2);
  });

  await t.test('57. CLI verify-cert verifies NI2A1 Ed25519 certificate offline against JWKS file', async () => {
    const jwksFile = path.join(tmpDir, 'jwks.json');
    fs.writeFileSync(jwksFile, JSON.stringify(jwksSnapshot), 'utf8');
    const ok = await runCli(['verify-cert', '--cert', seAssessmentCert, '--jwks', jwksFile, '--prefix', 'NI2A1']);
    assert.equal(ok.exitCode, 0);
    const bad = await runCli(['verify-cert', '--cert', 'NI2A1.bad.sig', '--jwks', jwksFile, '--prefix', 'NI2A1']);
    assert.equal(bad.exitCode, 2);
  });

  await t.test('58. Strict CSP Hygiene: zero inline scripts/styles/event handlers & zero innerHTML in public assets', () => {
    const pubDir = path.join(__dirname, '..', 'public');
    for (const htmlFile of ['index.html', 'portal.html']) {
      const content = fs.readFileSync(path.join(pubDir, htmlFile), 'utf8');
      assert.ok(!/<script[^>]*>[\s\S]*?\S[\s\S]*?<\/script>/i.test(content), `Inline script found in ${htmlFile}`);
      assert.ok(!/<style[\s>]/i.test(content), `Inline style tag found in ${htmlFile}`);
      assert.ok(!/\son[a-z]+\s*=/i.test(content), `Inline event handler found in ${htmlFile}`);
      assert.ok(!/\sstyle\s*=/i.test(content), `Inline style attribute found in ${htmlFile}`);
    }
    for (const jsFile of ['app.js', 'portal.js', 'widget.js']) {
      const content = fs.readFileSync(path.join(pubDir, jsFile), 'utf8');
      assert.ok(!content.includes('innerHTML'), `innerHTML found in ${jsFile}`);
      assert.ok(!content.includes('outerHTML'), `outerHTML found in ${jsFile}`);
      assert.ok(!content.includes('insertAdjacentHTML'), `insertAdjacentHTML found in ${jsFile}`);
    }
  });

  await t.test('59. 100% UI-to-API route parity across app.js, portal.js & widget.js', () => {
    const pubDir = path.join(__dirname, '..', 'public');
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js'];
    const foundRoutes = new Set();
    for (const f of uiFiles) {
      const src = fs.readFileSync(path.join(pubDir, f), 'utf8');
      const matches = src.match(/['"`](\/api\/[^'"`]+)['"`]/g) || [];
      for (const m of matches) {
        const clean = m.slice(1, -1).replace(/\$\{[^}]+\}/g, ':id');
        foundRoutes.add(clean);
      }
    }
    assert.ok(foundRoutes.size >= 15, `Expected >=15 UI API routes, found ${foundRoutes.size}`);
    for (const route of foundRoutes) {
      if (route.includes(':id')) {
        const suffix = route.split(':id').pop();
        const prefix = route.split(':id')[0];
        const regexSnippet = prefix.replace(/\//g, '\\/');
        assert.ok(
          serverSrc.includes(regexSnippet) && (!suffix || serverSrc.includes(suffix.replace(/\./g, '\\.'))),
          `Parameterized route ${route} missing in server.js`
        );
      } else {
        assert.ok(serverSrc.includes(`'${route}'`), `Static route ${route} missing in server.js`);
      }
    }
  });

  await t.test('60. SHA-256 tamper-evident audit chain integrity & AtomicStore cold-restart persistence', async () => {
    const chain = verifyAuditChain(app.store.getState().auditLog);
    assert.equal(chain.valid, true);
    assert.ok(chain.count >= 20);

    // Cold-restart from persisted AtomicStore file
    const app2 = createServer({ dataFile, allowLoopbackWebhooks: true });
    const { url: url2 } = await app2.listen(0, '127.0.0.1');
    try {
      const ent = await reqJson(url2, 'GET', `/api/entities/${seEntityId}/nis2-gate`, { apiKey: KEY_ADMIN });
      assert.equal(ent.status, 200);
      assert.equal(ent.json.decision, 'PASS');
      const aud = await reqJson(url2, 'GET', '/api/audit', { apiKey: KEY_ADMIN });
      assert.equal(aud.json.verification.valid, true);
    } finally {
      await app2.close();
    }
  });
});
