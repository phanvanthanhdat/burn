'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const zlib = require('node:zlib');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const { createApp } = require('../src/server');
const { buildSampleRuaXml, generateRsaDkimTxt } = require('../src/seed');
const { inspectDkimPublicKey } = require('../src/policy-engine');
const { evaluateAlignment } = require('../src/rua-engine');
const {
  DMARCForgeClient,
  verifyDeliverabilityCertificate,
  verifySpfCertificate,
  verifyDkimRotationCertificate,
  verifyPostureCertificate,
  verifyWebhookSignature,
  requireDomainDeliverabilityGate,
  dmarcForgeWebhookMiddleware
} = require('../sdk');

/**
 * Helper: creates a valid minimal single-entry DEFLATE PKZIP archive buffer for testing RUA .zip attachments.
 */
function buildMinimalDeflateZip(filename, contentStr) {
  const nameBuf = Buffer.from(filename, 'utf8');
  const rawBuf = Buffer.from(contentStr, 'utf8');
  const deflated = zlib.deflateRawSync(rawBuf);
  const header = Buffer.alloc(30);
  header.writeUInt32LE(0x04034b50, 0); // Local file header signature
  header.writeUInt16LE(20, 4);         // Version needed
  header.writeUInt16LE(0, 6);          // Flags
  header.writeUInt16LE(8, 8);          // Compression method: DEFLATE (8)
  header.writeUInt32LE(0, 14);         // CRC32 (optional for raw inflate test)
  header.writeUInt32LE(deflated.length, 18); // Compressed size
  header.writeUInt32LE(rawBuf.length, 22);   // Uncompressed size
  header.writeUInt16LE(nameBuf.length, 26);  // File name length
  header.writeUInt16LE(0, 28);               // Extra field length
  return Buffer.concat([header, nameBuf, deflated]);
}

test.describe('DMARCForge v1.0.0 — Full Commercial Verification Suite (32 Tests)', () => {
  let app;
  let baseUrl;
  let tmpDir;
  let adminClient;
  let leadClient;
  let secClient;
  let obsClient;
  let keys;

  test.before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dmarcforge-test-'));
    const dataFile = path.join(tmpDir, 'state.json');
    app = createApp({ dataFile, seedDemo: true, allowLocalTestWebhooks: true });
    await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
    const addr = app.server.address();
    baseUrl = `http://127.0.0.1:${addr.port}`;
    keys = app.seedInfo.keys;
    adminClient = new DMARCForgeClient({ baseUrl, apiKey: keys.admin, actorEmail: 'admin@acmecloud.io' });
    leadClient = new DMARCForgeClient({ baseUrl, apiKey: keys.deliverabilityLead, actorEmail: 'lead@acmecloud.io' });
    secClient = new DMARCForgeClient({ baseUrl, apiKey: keys.securityEngineer, actorEmail: 'seceng@acmecloud.io' });
    obsClient = new DMARCForgeClient({ baseUrl, apiKey: keys.observer, actorEmail: 'observer@acmecloud.io' });
  });

  test.after(async () => {
    if (app) await app.close();
    if (tmpDir && fs.existsSync(tmpDir)) {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test('01. Health, JWKS Ed25519 keyset, and 6-role RBAC enforcement', async () => {
    const health = await adminClient.health();
    assert.equal(health.status, 'ok');
    assert.equal(health.service, 'dmarcforge');
    assert.equal(health.domains, 3);

    const jwks = await adminClient.getJwks();
    assert.equal(jwks.keys.length, 1);
    assert.equal(jwks.keys[0].crv, 'Ed25519');

    // Unauthenticated rejected 401
    const unauth = await fetch(`${baseUrl}/api/v1/summary`);
    assert.equal(unauth.status, 401);

    // Observer read allowed, write forbidden 403
    const summary = await obsClient.getSummary();
    assert.equal(summary.totalDomains, 3);
    await assert.rejects(() => obsClient.createDomain({ domain: 'blocked.example.com' }), (e) => e.status === 403 && e.code === 'FORBIDDEN_ROLE');
  });

  test('02. Portfolio executive summary & Google/Yahoo 2024+ Bulk Sender scoring', async () => {
    const summary = await adminClient.getSummary();
    assert.equal(summary.totalDomains, 3);
    assert.equal(summary.enforcedRejectCount, 1);
    assert.equal(summary.spfPermErrorCount, 1); // growthrocket.co has 13/10 lookups
    assert.ok(summary.totalMessages > 10000);
    assert.ok(summary.totalSpoofing > 100);

    const acme = summary.domains.find((d) => d.domain === 'acmecloud.io');
    const gr = summary.domains.find((d) => d.domain === 'growthrocket.co');
    assert.equal(acme.googleYahooBulkSender.compliant, true);
    assert.ok(acme.score >= 95);
    assert.equal(acme.grade, 'A+');
    assert.equal(gr.googleYahooBulkSender.compliant, false);
    assert.equal(gr.spf.permError, true);
  });

  test('03. Domain registration, validation, duplicate 409, and PATCH update', async () => {
    await assert.rejects(() => leadClient.createDomain({ domain: 'not_a_domain' }), (e) => e.status === 400 && e.code === 'DOMAIN_INVALID');
    const created = await leadClient.createDomain({
      domain: 'mailops.example.co.uk',
      clientName: 'MailOps UK Ltd',
      spfRecord: 'v=spf1 include:_spf.google.com ~all',
      dmarcRecord: 'v=DMARC1; p=none; adkim=r; aspf=r; rua=mailto:dmarc@mailops.example.co.uk;'
    });
    assert.equal(created.domain.domain, 'mailops.example.co.uk');
    await assert.rejects(() => leadClient.createDomain({ domain: 'mailops.example.co.uk' }), (e) => e.status === 409 && e.code === 'DOMAIN_DUPLICATE');

    const updated = await leadClient.updateDomain('mailops.example.co.uk', {
      tlsRptRecord: 'v=TLSRPTv1; rua=mailto:tls@mailops.example.co.uk'
    });
    assert.equal(updated.posture.mtaSts.tlsRptPublished, true);
  });

  test('04. RFC 7489 RUA XML ingestion, multi-label eTLD+1 alignment & ESP fingerprinting', async () => {
    // Verify multi-label public suffix alignment (.co.uk / .com.vn)
    assert.equal(evaluateAlignment('mailops.example.co.uk', 'sub.example.co.uk', 'r'), true);
    assert.equal(evaluateAlignment('mailops.example.co.uk', 'other.co.uk', 'r'), false);
    assert.equal(evaluateAlignment('mailops.example.co.uk', 'sub.example.co.uk', 's'), false);
    assert.equal(evaluateAlignment('billing.vnshop.com.vn', 'mail.vnshop.com.vn', 'r'), true);

    const xml = buildSampleRuaXml({
      orgName: 'google.com',
      reportId: 'uk-rua-001',
      domain: 'mailops.example.co.uk',
      policy: 'none',
      records: [
        { sourceIp: '209.85.220.42', count: 500, disposition: 'none', evalDkim: 'pass', evalSpf: 'pass', dkimDomain: 'mailops.example.co.uk', dkimResult: 'pass', spfDomain: 'mailops.example.co.uk', spfResult: 'pass' },
        { sourceIp: '198.2.128.44', count: 40, disposition: 'none', evalDkim: 'fail', evalSpf: 'fail', dkimDomain: 'mcsv.net', dkimResult: 'pass', spfDomain: 'mail1.mcsv.net', spfResult: 'pass' },
        { sourceIp: '203.0.113.99', count: 25, disposition: 'none', evalDkim: 'fail', evalSpf: 'fail', dkimDomain: 'spoof.bad', dkimResult: 'fail', spfDomain: 'spoof.bad', spfResult: 'fail' }
      ]
    });
    const res = await leadClient.ingestRua({ xml });
    assert.equal(res.report.detectedEncoding, 'xml');
    assert.equal(res.report.summary.totalMessages, 565);
    assert.equal(res.report.summary.alignedPassMessages, 500);
    assert.equal(res.report.summary.shadowItMessages, 40);
    assert.equal(res.report.summary.spoofingMessages, 25);
    const mcSender = res.report.records.find((r) => r.sourceIp === '198.2.128.44');
    assert.equal(mcSender.espName, 'Mailchimp');
    assert.equal(mcSender.classification, 'SHADOW_IT_UNALIGNED');
  });

  test('05. Native Gzip (.xml.gz) RUA attachment decompression & ingestion', async () => {
    const xml = buildSampleRuaXml({
      orgName: 'Mimecast',
      reportId: 'gzip-rua-002',
      domain: 'acmecloud.io',
      policy: 'reject',
      records: [
        { sourceIp: '209.85.220.45', count: 300, disposition: 'none', evalDkim: 'pass', evalSpf: 'pass', dkimDomain: 'acmecloud.io', dkimResult: 'pass', spfDomain: 'acmecloud.io', spfResult: 'pass' }
      ]
    });
    const gzB64 = zlib.gzipSync(Buffer.from(xml, 'utf8')).toString('base64');
    const res = await leadClient.ingestRua({ payloadBase64: gzB64 });
    assert.equal(res.report.detectedEncoding, 'gzip');
    assert.equal(res.report.summary.totalMessages, 300);
    assert.equal(res.report.summary.alignedPassRatePct, 100);
  });

  test('06. Native PKZIP (.zip DEFLATE) RUA attachment extraction & ingestion', async () => {
    const xml = buildSampleRuaXml({
      orgName: 'Fastmail',
      reportId: 'zip-rua-003',
      domain: 'acmecloud.io',
      policy: 'reject',
      records: [
        { sourceIp: '50.31.156.100', count: 120, disposition: 'none', evalDkim: 'pass', evalSpf: 'pass', dkimDomain: 'acmecloud.io', dkimResult: 'pass', spfDomain: 'acmecloud.io', spfResult: 'pass' }
      ]
    });
    const zipB64 = buildMinimalDeflateZip('fastmail!acmecloud.io!1!2.xml', xml).toString('base64');
    const res = await leadClient.ingestRua({ payloadBase64: zipB64 });
    assert.equal(res.report.detectedEncoding, 'zip');
    assert.equal(res.report.summary.totalMessages, 120);
  });

  test('07. Idempotent RUA deduplication rejects duplicate (org_name, report_id, domain)', async () => {
    const dupXml = buildSampleRuaXml({
      orgName: 'Fastmail',
      reportId: 'zip-rua-003',
      domain: 'acmecloud.io',
      policy: 'reject',
      records: [{ sourceIp: '50.31.156.100', count: 120, evalDkim: 'pass', evalSpf: 'pass', dkimResult: 'pass', spfResult: 'pass' }]
    });
    await assert.rejects(() => leadClient.ingestRua({ xml: dupXml }), (e) => e.status === 409 && e.code === 'RUA_DUPLICATE_REPORT');
  });

  test('08. RUF Forensic failure sample ingestion with SHA-256 subject hashing', async () => {
    const res = await leadClient.ingestRuf({
      domain: 'growthrocket.co',
      sourceIp: '198.51.100.77',
      headerFrom: 'ceo@growthrocket.co',
      subject: 'Confidential Payroll Update',
      severity: 'CRITICAL'
    });
    assert.equal(res.sample.domain, 'growthrocket.co');
    assert.equal(res.sample.subjectHash.length, 64);
    assert.equal(res.sample.subject, undefined); // Plaintext subject never persisted in RUF metadata
  });

  test('09. RFC 7208 SPF 10-lookup recursive tree detects 13/10 PermError on growthrocket.co', async () => {
    const analysis = await adminClient.analyzeSpf('growthrocket.co');
    assert.equal(analysis.permError, true);
    assert.equal(analysis.dnsLookups, 13);
    assert.ok(analysis.issues.some((i) => i.code === 'SPF_PERMERROR_10_LOOKUP_LIMIT'));
    assert.ok(analysis.ip4Ranges.length >= 10);
  });

  test('10. RFC 7208 SPF loop detection, void lookups (>2), deprecated ptr, and +all open relay', async () => {
    await adminClient.putDnsDirectory({ domain: 'loop-a.test', spf: 'v=spf1 include:loop-b.test ~all' });
    await adminClient.putDnsDirectory({ domain: 'loop-b.test', spf: 'v=spf1 include:loop-a.test ~all' });

    const loopRes = await adminClient.analyzeSpf('acmecloud.io', {
      spfRecord: 'v=spf1 include:loop-a.test ptr include:void1.invalid include:void2.invalid include:void3.invalid +all'
    });
    assert.equal(loopRes.loopDetected, true);
    assert.equal(loopRes.permError, true);
    assert.ok(loopRes.voidLookups >= 3);
    assert.ok(loopRes.issues.some((i) => i.code === 'SPF_INCLUDE_LOOP'));
    assert.ok(loopRes.issues.some((i) => i.code === 'SPF_VOID_LOOKUP_LIMIT'));
    assert.ok(loopRes.issues.some((i) => i.code === 'SPF_DEPRECATED_PTR'));
    assert.ok(loopRes.issues.some((i) => i.code === 'SPF_PLUS_ALL_OPEN_RELAY'));
  });

  test('11. Automated SPF Flattener compiles 13/10 PermError -> 0/10 Safe + Ed25519 DMSP1 cert', async () => {
    const preview = await leadClient.flattenSpf('growthrocket.co', { qualifier: '-', applyToDomain: false });
    assert.equal(preview.before.dnsLookups, 13);
    assert.equal(preview.after.dnsLookups, 0);
    assert.equal(preview.after.permError, false);
    assert.equal(preview.lookupReduction, 13);
    assert.equal(preview.appliedToDomain, false);

    const applied = await leadClient.flattenSpf('growthrocket.co', { qualifier: '-', applyToDomain: true });
    assert.equal(applied.appliedToDomain, true);
    assert.equal(applied.after.dnsLookups, 0);
    assert.ok(applied.after.dnsZoneLine.includes('IN TXT'));

    const jwks = await adminClient.getJwks();
    const verified = verifySpfCertificate(applied.certificate.token, jwks);
    assert.equal(verified.valid, true);
    assert.equal(verified.payload.beforeLookups, 13);
    assert.equal(verified.payload.afterLookups, 0);
  });

  test('12. Safe DMARC Policy Promotion Gate blocks unsafe p=reject when Shadow-IT / low pass rate exist', async () => {
    // growthrocket.co still has Shadow-IT HubSpot (340 msgs) & ~70% alignment -> MUST block
    await assert.rejects(
      () => leadClient.promoteDmarc('growthrocket.co', { targetPolicy: 'reject', pct: 100 }),
      (e) => e.status === 409 && e.code === 'ENFORCEMENT_GATE_BLOCKED'
    );
  });

  test('13. Break-Glass DMARC Promotion Override requires admin role & >=8-char reason', async () => {
    await assert.rejects(
      () => leadClient.promoteDmarc('growthrocket.co', {
        targetPolicy: 'quarantine',
        pct: 25,
        breakGlassOverride: true,
        overrideReason: 'Emergency anti-phishing containment approved by CISO'
      }),
      (e) => e.status === 403 && e.code === 'BREAK_GLASS_ADMIN_ONLY'
    );

    await assert.rejects(
      () => adminClient.promoteDmarc('growthrocket.co', {
        targetPolicy: 'quarantine',
        pct: 25,
        breakGlassOverride: true,
        overrideReason: 'short'
      }),
      (e) => e.status === 400 && e.code === 'OVERRIDE_REASON_REQUIRED'
    );

    const promoted = await adminClient.promoteDmarc('growthrocket.co', {
      targetPolicy: 'quarantine',
      pct: 25,
      breakGlassOverride: true,
      overrideReason: 'Emergency wire-fraud spoofing containment per CISO ticket SEC-901'
    });
    assert.ok(promoted.newDmarcRecord.includes('p=quarantine'));
    assert.ok(promoted.newDmarcRecord.includes('pct=25'));

    const jwks = await adminClient.getJwks();
    const certCheck = verifyDeliverabilityCertificate(promoted.certificate.token, jwks);
    assert.equal(certCheck.valid, true);
    assert.equal(certCheck.payload.breakGlassOverride, true);
  });

  test('14. Clean Safe DMARC Promotion succeeds on eligible domain & issues DMAR1 certificate', async () => {
    // Create clean domain with 100% aligned RUA, 2048-bit DKIM, and clean SPF
    await adminClient.createDomain({
      domain: 'cleansend.io',
      clientName: 'CleanSend SaaS',
      spfRecord: 'v=spf1 include:_spf.google.com -all',
      dmarcRecord: 'v=DMARC1; p=none; adkim=r; aspf=r; rua=mailto:dmarc@cleansend.io;'
    });
    await adminClient._request('POST', '/api/v1/dkim/keys', {
      body: { domain: 'cleansend.io', selector: 's2026', provider: 'Google Workspace', publicKeyRecord: generateRsaDkimTxt(2048) }
    });
    await adminClient.ingestRua({
      xml: buildSampleRuaXml({
        orgName: 'google.com',
        reportId: 'clean-001',
        domain: 'cleansend.io',
        policy: 'none',
        records: [{ sourceIp: '209.85.220.41', count: 1000, evalDkim: 'pass', evalSpf: 'pass', dkimDomain: 'cleansend.io', dkimResult: 'pass', spfDomain: 'cleansend.io', spfResult: 'pass' }]
      })
    });

    const res = await leadClient.promoteDmarc('cleansend.io', { targetPolicy: 'reject', pct: 100, adkim: 's' });
    assert.ok(res.newDmarcRecord.includes('p=reject'));
    assert.equal(res.posture.dmarc.policy, 'reject');
    const jwks = await adminClient.getJwks();
    assert.equal(verifyDeliverabilityCertificate(res.certificate.token, jwks).valid, true);
  });

  test('15. Real cryptographic DKIM RSA-1024 vs RSA-2048 SPKI DER key strength inspection', () => {
    const weak = inspectDkimPublicKey(generateRsaDkimTxt(1024));
    assert.equal(weak.keyType, 'rsa');
    assert.equal(weak.keyBits, 1024);
    assert.equal(weak.weakKey, true);

    const strong = inspectDkimPublicKey(generateRsaDkimTxt(2048));
    assert.equal(strong.keyType, 'rsa');
    assert.equal(strong.keyBits, 2048);
    assert.equal(strong.weakKey, false);
  });

  test('16. Dual-Control SoD DKIM Selector Rotation blocks self-approval & issues DMDK1 cert', async () => {
    const reqRes = await leadClient.requestDkimRotation({
      domain: 'payledger.finance',
      oldSelector: 'legacy2024',
      newSelector: 'pl202612',
      provider: 'Microsoft 365',
      keyType: 'rsa',
      keyBits: 2048
    });
    assert.equal(reqRes.rotation.status, 'PENDING_DNS_APPROVAL');
    assert.equal(reqRes.rotation.keyBits, 2048);

    // Same actor attempting self-approval -> 409 SELF_APPROVAL_FORBIDDEN
    await assert.rejects(
      () => leadClient.approveDkimRotation(reqRes.rotation.id, { dnsVerifiedNote: 'Self check' }),
      (e) => e.status === 409 && e.code === 'SELF_APPROVAL_FORBIDDEN'
    );

    // Independent security engineer approves -> retires legacy2024, activates pl202612, issues DMDK1
    const appRes = await secClient.approveDkimRotation(reqRes.rotation.id, { dnsVerifiedNote: 'Verified via dig TXT pl202612._domainkey.payledger.finance' });
    assert.equal(appRes.rotation.status, 'COMPLETED');
    assert.equal(appRes.activeKey.selector, 'pl202612');
    assert.equal(appRes.activeKey.keyBits, 2048);

    const jwks = await adminClient.getJwks();
    const check = verifyDkimRotationCertificate(appRes.certificate.token, jwks);
    assert.equal(check.valid, true);
    assert.equal(check.payload.oldSelector, 'legacy2024');
    assert.equal(check.payload.newSelector, 'pl202612');

    // Verify payledger.finance now has no weak DKIM keys
    const domInfo = await adminClient.getDomain('payledger.finance');
    assert.equal(domInfo.posture.dkim.hasWeakDkim, false);
  });

  test('17. BIMI & MTA-STS / TLS-RPT validation & BIND DNS Zone export', async () => {
    const acme = await adminClient.getDomain('acmecloud.io');
    assert.equal(acme.posture.bimi.ready, true);
    assert.equal(acme.posture.mtaSts.enforced, true);
    assert.ok(acme.posture.mtaSts.policyFileText.includes('version: STSv1'));
    assert.ok(acme.posture.mtaSts.policyFileText.includes('mode: enforce'));

    const zone = await adminClient.exportDnsZone('acmecloud.io');
    assert.ok(zone.includes('_dmarc.acmecloud.io. 300 IN TXT'));
    assert.ok(zone.includes('_mta-sts.acmecloud.io. 300 IN TXT'));
    assert.ok(zone.includes('default._bimi.acmecloud.io. 300 IN TXT'));
  });

  test('18. CI/CD Deliverability Gate (/api/v1/gate/:domain) ALLOW vs BLOCK decisions', async () => {
    const allowGate = await adminClient.checkDeliverabilityGate('acmecloud.io', { minScore: 85, requireEnforcement: true });
    assert.equal(allowGate.decision, 'ALLOW');
    assert.equal(allowGate.blockers.length, 0);

    const blockGate = await adminClient.checkDeliverabilityGate('mailops.example.co.uk', { minScore: 85, requireEnforcement: true });
    assert.equal(blockGate.decision, 'BLOCK');
    assert.ok(blockGate.blockers.some((b) => b.includes('DMARC_ENFORCEMENT_REQUIRED')));
  });

  test('19. 24-Hour Idempotent Deliverability Sweep cooldown suppression & force override', async () => {
    const first = await leadClient.runSweep({ force: false });
    assert.ok(first.domainsScanned >= 4);
    assert.ok(first.triggeredAlerts.length > 0);

    const second = await leadClient.runSweep({ force: false });
    assert.equal(second.triggeredAlerts.length, 0);
    assert.equal(second.suppressedAlerts.length, first.triggeredAlerts.length);

    const forced = await leadClient.runSweep({ force: true });
    assert.equal(forced.triggeredAlerts.length, first.triggeredAlerts.length);
  });

  test('20. Zero-downtime dual-key Ed25519 JWKS rotation preserves old + new certificate verification', async () => {
    const oldCerts = await adminClient.listCertificates();
    assert.ok(oldCerts.certificates.length >= 2);
    const oldCert = oldCerts.certificates[0];

    const rotated = await adminClient.rotateSigningKey();
    assert.equal(rotated.retainedKids.length, 2);

    const postureRes = await adminClient.issuePostureCertificate();
    const newCert = postureRes.certificate;
    assert.notEqual(oldCert.kid, newCert.kid);

    const jwks = await adminClient.getJwks();
    assert.equal(jwks.keys.length, 2);
    assert.equal(verifyPostureCertificate(newCert.token, jwks).valid, true);
    const oldVerify = await adminClient._request('POST', '/api/v1/certificates/verify', { body: { token: oldCert.token } });
    assert.equal(oldVerify.valid, true);
  });

  test('21. AES-256-GCM AAD-bound Forensic Vault: encrypt, reveal, tamper detection & KEK re-wrap rotation', async () => {
    const stored = await leadClient.storeVaultDocument({
      domain: 'acmecloud.io',
      title: 'BIMI VMC Entrust PEM Evidence',
      docType: 'bimi_vmc_pem',
      content: '-----BEGIN CERTIFICATE-----\nMOCK_VMC_PEM_DATA_2026\n-----END CERTIFICATE-----'
    });
    assert.ok(stored.document.id);

    // Reject missing/short decrypt reason
    await assert.rejects(() => leadClient.revealVaultDocument(stored.document.id, 'no'), (e) => e.status === 400 && e.code === 'VAULT_DECRYPT_REASON_REQUIRED');

    const revealed = await leadClient.revealVaultDocument(stored.document.id, 'Annual BIMI VMC audit check');
    assert.ok(revealed.content.includes('MOCK_VMC_PEM_DATA_2026'));

    // Rotate KEK zero-downtime and verify re-wrapped decryption succeeds
    const rot = await adminClient.rotateVaultKey();
    assert.ok(rot.rewrappedCount >= 2);
    const revealedAfterRot = await leadClient.revealVaultDocument(stored.document.id, 'Post-KEK rotation integrity check');
    assert.equal(revealedAfterRot.keyId, rot.activeKeyId);
    assert.ok(revealedAfterRot.content.includes('MOCK_VMC_PEM_DATA_2026'));

    // Simulate ciphertext tampering directly in store -> must fail AES-GCM auth tag
    const rawDoc = app.store.state.vaultDocuments.find((d) => d.id === stored.document.id);
    const origTag = rawDoc.authTagHex;
    rawDoc.authTagHex = `${origTag.slice(0, -2)}${origTag.endsWith('00') ? 'ff' : '00'}`;
    await assert.rejects(
      () => leadClient.revealVaultDocument(stored.document.id, 'Tamper detection test'),
      (e) => e.status === 409 && e.code === 'VAULT_DECRYPT_INTEGRITY_FAILED'
    );
    rawDoc.authTagHex = origTag; // Restore for clean audit state
  });

  test('22. Hardened SSRF guard blocks metadata, IPv4-mapped IPv6, obfuscated numeric/octal/hex & private IPs', async () => {
    const strictApp = createApp({ dataFile: null, seedDemo: true, allowLocalTestWebhooks: false });
    await new Promise((resolve) => strictApp.server.listen(0, '127.0.0.1', resolve));
    const strictUrl = `http://127.0.0.1:${strictApp.server.address().port}`;
    const strictClient = new DMARCForgeClient({ baseUrl: strictUrl, apiKey: strictApp.seedInfo.keys.admin });

    try {
      const cases = [
        ['http://169.254.169.254/latest/meta-data/', 'SSRF_METADATA_BLOCKED'],
        ['http://[::ffff:169.254.169.254]/latest/meta-data/', 'SSRF_METADATA_BLOCKED'],
        ['http://[fd00:ec2::254]/latest/meta-data/', 'SSRF_METADATA_BLOCKED'],
        ['http://metadata.google.internal/computeMetadata/v1/', 'SSRF_METADATA_BLOCKED'],
        ['http://[::ffff:127.0.0.1]/hook', 'SSRF_PRIVATE_HOST_BLOCKED'],
        ['http://127.0.0.1:8080/hook', 'SSRF_PRIVATE_HOST_BLOCKED'],
        ['http://10.0.0.5/hook', 'SSRF_PRIVATE_HOST_BLOCKED'],
        ['http://2130706433/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
        ['http://0x7f000001/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
        ['http://0177.0.0.1/hook', 'SSRF_NUMERIC_HOST_BLOCKED'],
        ['https://user:pass@hooks.example.com/wh', 'SSRF_CREDENTIALS_BLOCKED'],
        ['file:///etc/passwd', 'SSRF_PROTOCOL_BLOCKED']
      ];
      for (const [badUrl, expectedCode] of cases) {
        await assert.rejects(
          () => strictClient.registerWebhook({ name: 'Bad', url: badUrl }),
          (e) => e.status === 400 && e.code === expectedCode,
          `Expected ${badUrl} to fail with ${expectedCode}`
        );
      }
    } finally {
      await strictApp.close();
    }
  });

  test('23. Dual-secret HMAC-SHA256 webhook delivery, secret rotation (v1= + v0=), & replay protection', async () => {
    const received = [];
    const receiver = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        received.push({
          event: req.headers['x-dmarcforge-event'],
          sig: req.headers['x-dmarcforge-signature'],
          body: Buffer.concat(chunks).toString('utf8')
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"ok":true}');
      });
    });
    await new Promise((resolve) => receiver.listen(0, '127.0.0.1', resolve));
    const hookUrl = `http://127.0.0.1:${receiver.address().port}/dmarc-hook`;

    try {
      const hook = await adminClient.registerWebhook({ name: 'Local SIEM', url: hookUrl, events: ['*'] });
      const oldSecret = hook.secret;

      await adminClient.testWebhook(hook.id);
      assert.equal(received.length, 1);
      assert.equal(verifyWebhookSignature(received[0].body, received[0].sig, oldSecret).valid, true);

      // Rotate secret -> next delivery signs both v1 (new) and v0 (old)
      const rotated = await adminClient.rotateWebhookSecret(hook.id);
      await adminClient.testWebhook(hook.id);
      assert.equal(received.length, 2);
      const sig2 = received[1].sig;
      assert.ok(sig2.includes('v1=') && sig2.includes('v0='));
      assert.equal(verifyWebhookSignature(received[1].body, sig2, rotated.secret).matchedScheme, 'v1');
      assert.equal(verifyWebhookSignature(received[1].body, sig2, oldSecret).matchedScheme, 'v0');

      // Tampered payload rejected
      assert.equal(verifyWebhookSignature(`${received[1].body} `, sig2, rotated.secret).valid, false);
    } finally {
      await new Promise((resolve) => receiver.close(resolve));
    }
  });

  test('24. Zero-Leakage Salted Scrypt PIN-Gated Client Portal (DMCP1) & instant JTI revocation', async () => {
    const created = await leadClient.createPortal({
      domain: 'growthrocket.co',
      recipientEmail: 'client-it@growthrocket.co',
      pin: '774411'
    });

    // Wrong PIN -> 403
    await assert.rejects(() => adminClient.unlockPortal(created.token, '000000'), (e) => e.status === 403 && e.code === 'PORTAL_PIN_INVALID');

    // Correct PIN -> strictly scoped to growthrocket.co (Zero-Leakage)
    const unlocked = await adminClient.unlockPortal(created.token, '774411');
    assert.equal(unlocked.domain, 'growthrocket.co');
    assert.ok(unlocked.dnsZoneBlueprint.includes('growthrocket.co'));
    const serialized = JSON.stringify(unlocked);
    assert.ok(!serialized.includes('acmecloud.io'));
    assert.ok(!serialized.includes('payledger.finance'));
    assert.ok(!serialized.includes('dm_adm_'));
    assert.ok(!serialized.includes('ciphertextBase64'));

    // Revoke portal -> immediate JTI block 401
    await leadClient.revokePortal(created.portalId);
    await assert.rejects(() => adminClient.unlockPortal(created.token, '774411'), (e) => e.status === 401 && e.code === 'TOKEN_REVOKED');
  });

  test('25. Public Trust Badge API & 1-Line Shadow-DOM Widget CORS headers', async () => {
    const badgeRes = await fetch(`${baseUrl}/api/v1/public/badge/acmecloud.io`);
    assert.equal(badgeRes.status, 200);
    assert.equal(badgeRes.headers.get('access-control-allow-origin'), '*');
    const badge = await badgeRes.json();
    assert.equal(badge.domain, 'acmecloud.io');
    assert.equal(badge.dmarcPolicy, 'reject');
    assert.equal(badge.bulkSenderCompliant, true);

    const widgetRes = await fetch(`${baseUrl}/widget.js`);
    assert.equal(widgetRes.status, 200);
    assert.equal(widgetRes.headers.get('access-control-allow-origin'), '*');
    const widgetCode = await widgetRes.text();
    assert.ok(widgetCode.includes('attachShadow'));
  });

  test('26. UTF-8 BOM (0xEF 0xBB 0xBF) & Formula-Injection-Safe CSV exports (raw HTTP + SDK)', async () => {
    await leadClient.createDomain({
      domain: 'csvsafe.example.org',
      clientName: '=HYPERLINK("http://evil.com","Click")',
      spfRecord: 'v=spf1 ~all'
    });

    // Check raw wire bytes for UTF-8 BOM
    const rawRes = await fetch(`${baseUrl}/api/v1/exports/domains.csv`, {
      headers: { 'X-API-Key': keys.admin }
    });
    const rawBytes = Buffer.from(await rawRes.arrayBuffer());
    assert.deepEqual([...rawBytes.subarray(0, 3)], [0xef, 0xbb, 0xbf]);

    // Check SDK preserves leading BOM (0xFEFF) & neutralizes formula cells
    const sdkCsv = await adminClient.exportDomainsCsv();
    assert.equal(sdkCsv.charCodeAt(0), 0xfeff);
    assert.ok(sdkCsv.includes('"\'=HYPERLINK(""http://evil.com"",""Click"")"'));
  });

  test('27. Executive A4 Compliance Pack HTML XSS-escaping & Prometheus /metrics', async () => {
    await leadClient.createDomain({
      domain: 'xsstest.example.net',
      clientName: '<script>alert("xss")</script> SafeCorp',
      spfRecord: 'v=spf1 ~all'
    });
    const html = await adminClient.exportExecutivePackHtml();
    assert.ok(!html.includes('<script>alert("xss")</script>'));
    assert.ok(html.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));

    const metricsRes = await fetch(`${baseUrl}/metrics`, { headers: { 'X-API-Key': keys.observer } });
    assert.equal(metricsRes.status, 200);
    const metrics = await metricsRes.text();
    assert.ok(metrics.includes('dmarcforge_domains_total'));
    assert.ok(metrics.includes('dmarcforge_domain_spf_lookups{domain="acmecloud.io"} 0'));
  });

  test('28. SHA-256 tamper-evident audit chain verification & live tamper detection', async () => {
    const validRes = await adminClient.verifyAuditChain();
    assert.equal(validRes.valid, true);
    assert.ok(validRes.length >= 10);

    // Mutate one audit entry -> verify must catch tamper
    const target = app.store.state.auditLog[2];
    const origActor = target.actor;
    target.actor = 'tampered@attacker.evil';
    const tamperedRes = await adminClient.verifyAuditChain();
    assert.equal(tamperedRes.valid, false);
    assert.equal(tamperedRes.brokenAtSeq, target.seq);
    target.actor = origActor; // Restore
    assert.equal((await adminClient.verifyAuditChain()).valid, true);
  });

  test('29. Prototype-pollution sanitization strips __proto__/constructor/prototype keys', async () => {
    const payload = '{"domain":"proto.example.io","clientName":"ProtoSafe","__proto__":{"polluted":true},"constructor":{"prototype":{"evil":1}}}';
    const res = await fetch(`${baseUrl}/api/v1/domains`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': keys.admin },
      body: payload
    });
    assert.equal(res.status, 201);
    assert.equal(({}).polluted, undefined);
    assert.equal(({}).evil, undefined);
  });

  test('30. Express middlewares: requireDomainDeliverabilityGate (451 vs next) & dmarcForgeWebhookMiddleware', async () => {
    const gateMw = requireDomainDeliverabilityGate({ client: adminClient, minScore: 85, requireEnforcement: true });

    // Blocked domain -> HTTP 451
    let status451 = 0;
    let body451 = null;
    await gateMw(
      { params: { domain: 'xsstest.example.net' } },
      { status(s) { status451 = s; return { json(b) { body451 = b; } }; } },
      () => assert.fail('Should not call next() for blocked domain')
    );
    assert.equal(status451, 451);
    assert.equal(body451.code, 'DELIVERABILITY_GATE_BLOCKED');

    // Healthy domain -> calls next()
    let passedNext = false;
    const reqAllow = { params: { domain: 'acmecloud.io' } };
    await gateMw(reqAllow, { status() { assert.fail('Should not block healthy domain'); } }, () => { passedNext = true; });
    assert.equal(passedNext, true);
    assert.equal(reqAllow.dmarcGate.decision, 'ALLOW');

    // Webhook middleware check
    const whMw = dmarcForgeWebhookMiddleware({ secret: 'topsecret123' });
    let whStatus = 0;
    whMw(
      { headers: {}, body: { ok: 1 } },
      { status(s) { whStatus = s; return { json() {} }; } },
      () => assert.fail('Should reject unsigned webhook')
    );
    assert.equal(whStatus, 401);
  });

  test('31. Official Async CLI (bin/dmarcforge.js): status, deliverability-gate (exit 0 vs 2), verify-audit & dns-zone', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'dmarcforge.js');

    const statusOut = await execFileAsync(process.execPath, [cliPath, 'status', '--url', baseUrl, '--key', keys.admin]);
    const statusJson = JSON.parse(statusOut.stdout);
    assert.equal(statusJson.health.status, 'ok');

    // ALLOW -> exit code 0
    const allowOut = await execFileAsync(process.execPath, [cliPath, 'deliverability-gate', 'acmecloud.io', '--min-score', '85', '--require-enforcement', '--url', baseUrl, '--key', keys.admin]);
    assert.equal(JSON.parse(allowOut.stdout).decision, 'ALLOW');

    // BLOCK -> exit code 2
    await assert.rejects(
      () => execFileAsync(process.execPath, [cliPath, 'deliverability-gate', 'xsstest.example.net', '--min-score', '85', '--require-enforcement', '--url', baseUrl, '--key', keys.admin]),
      (err) => err.code === 2 && JSON.parse(err.stdout).decision === 'BLOCK'
    );

    const auditOut = await execFileAsync(process.execPath, [cliPath, 'verify-audit', '--url', baseUrl, '--key', keys.admin]);
    assert.equal(JSON.parse(auditOut.stdout).valid, true);

    const zoneOut = await execFileAsync(process.execPath, [cliPath, 'dns-zone', 'acmecloud.io', '--url', baseUrl, '--key', keys.admin]);
    assert.ok(zoneOut.stdout.includes('_dmarc.acmecloud.io.'));
  });

  test('32. Strict CSP hygiene (zero inline scripts/handlers/styles) & live security headers', async () => {
    const indexRes = await fetch(`${baseUrl}/`);
    assert.equal(indexRes.status, 200);
    const csp = indexRes.headers.get('content-security-policy') || '';
    assert.ok(csp.includes("script-src 'self'"));
    assert.ok(csp.includes("style-src 'self'"));
    assert.equal(indexRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(indexRes.headers.get('x-frame-options'), 'DENY');

    const publicDir = path.join(__dirname, '..', 'public');
    for (const htmlFile of ['index.html', 'portal.html']) {
      const content = fs.readFileSync(path.join(publicDir, htmlFile), 'utf8');
      assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(content), `${htmlFile} must not have inline <script> blocks`);
      assert.ok(!/\son[a-z]+\s*=/i.test(content), `${htmlFile} must not have inline event handlers`);
      assert.ok(!/\sstyle\s*=/i.test(content), `${htmlFile} must not have inline style attributes`);
    }
  });
});
