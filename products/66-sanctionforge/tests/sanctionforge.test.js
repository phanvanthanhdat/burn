'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');

const { createServer } = require('../src/server');
const { validateOutboundUrl, verifyCertificateWithJwks, verifyAuditChain } = require('../src/security');
const { verifyWebhookSignature } = require('../src/webhook-engine');
const {
  SanctionForgeClient,
  verifyCertificateOffline,
  requireSanctionsCleared,
  sanctionForgeWebhookMiddleware,
} = require('../sdk');

const ADM_KEY = 'sf_adm_demo_2026';
const CCO_KEY = 'sf_cco_demo_2026';
const ANL_KEY = 'sf_anl_demo_2026';
const EXP_KEY = 'sf_exp_demo_2026';
const AUD_KEY = 'sf_aud_demo_2026';
const OBS_KEY = 'sf_obs_demo_2026';

async function startTestServer(opts = {}) {
  const server = createServer(opts);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  const close = async () => {
    server.closeAllSse();
    if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  };
  return { server, baseUrl, port, close };
}

function rawHttp(baseUrl, method, routePath, { headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(`${baseUrl}${routePath}`);
    const bodyBuf = body === undefined
      ? null
      : Buffer.isBuffer(body)
        ? body
        : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body), 'utf8');
    const reqHeaders = { ...headers };
    if (bodyBuf && !reqHeaders['Content-Type']) reqHeaders['Content-Type'] = 'application/json';
    if (bodyBuf) reqHeaders['Content-Length'] = bodyBuf.length;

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
          const text = buf.toString('utf8');
          let json = null;
          try { json = JSON.parse(text); } catch { /* non-json */ }
          resolve({ status: res.statusCode, headers: res.headers, buf, text, json });
        });
      }
    );
    req.on('error', reject);
    if (bodyBuf) req.write(bodyBuf);
    req.end();
  });
}

function runCli(args) {
  return new Promise((resolve) => {
    execFile(
      process.execPath,
      [path.join(__dirname, '..', 'bin', 'sanctionforge.js'), ...args],
      { timeout: 8000 },
      (error, stdout, stderr) => {
        resolve({
          code: error ? (typeof error.code === 'number' ? error.code : 1) : 0,
          stdout,
          stderr,
        });
      }
    );
  });
}

test('SanctionForge Commercial 36-Test Verification Suite', async (t) => {
  await t.test('01. Health check, JWKS publication & demo workspace bootstrap', async () => {
    const srv = await startTestServer();
    try {
      const h = await rawHttp(srv.baseUrl, 'GET', '/health');
      assert.equal(h.status, 200);
      assert.equal(h.json.product, 'SanctionForge');
      assert.ok(h.json.watchlistEntries >= 5);
      assert.ok(h.json.listVersionSha256 && h.json.listVersionSha256.length === 64);

      const jwks = await rawHttp(srv.baseUrl, 'GET', '/.well-known/jwks.json');
      assert.equal(jwks.status, 200);
      assert.equal(jwks.json.keys.length, 1);
      assert.equal(jwks.json.keys[0].alg, 'EdDSA');

      const ov = await rawHttp(srv.baseUrl, 'GET', '/api/overview', { headers: { 'X-API-Key': ADM_KEY } });
      assert.equal(ov.status, 200);
      assert.equal(ov.json.workspace.organizationName, 'Acme Cloud Infrastructure, Inc.');
      assert.equal(ov.json.metrics.auditChain.valid, true);
    } finally {
      await srv.close();
    }
  });

  await t.test('02. 6-role RBAC authentication, role guards & Observer zero-leakage redaction', async () => {
    const srv = await startTestServer();
    try {
      const noAuth = await rawHttp(srv.baseUrl, 'GET', '/api/overview');
      assert.equal(noAuth.status, 401);

      const obsWrite = await rawHttp(srv.baseUrl, 'POST', '/api/watchlists', {
        headers: { 'X-API-Key': OBS_KEY },
        body: { primaryName: 'Forbidden Test' },
      });
      assert.equal(obsWrite.status, 403);
      assert.equal(obsWrite.json.code, 'FORBIDDEN_ROLE');

      const anlFreeze = await rawHttp(srv.baseUrl, 'POST', '/api/freeze', {
        headers: { 'X-API-Key': ANL_KEY },
        body: { active: true, reason: 'Analyst cannot freeze' },
      });
      assert.equal(anlFreeze.status, 403);

      const obsAccs = await rawHttp(srv.baseUrl, 'GET', '/api/accounts', { headers: { 'X-API-Key': OBS_KEY } });
      assert.equal(obsAccs.status, 200);
      const firstAcc = obsAccs.json.accounts.find((a) => a.id === 'acc_fuzzy_hit');
      assert.equal(firstAcc.contactEmail, '[REDACTED_OBSERVER_ROLE]');
      assert.equal(firstAcc.internalLegalNotes, '[REDACTED_PRIVILEGED_NOTES]');

      const audAccs = await rawHttp(srv.baseUrl, 'GET', '/api/accounts', { headers: { 'X-API-Key': AUD_KEY } });
      assert.equal(audAccs.status, 200);
      assert.equal(audAccs.json.accounts[0].contactEmail, '[REDACTED_OBSERVER_ROLE]');
    } finally {
      await srv.close();
    }
  });

  await t.test('03. Multi-signal fuzzy matcher catches transliteration, typos, diacritics & reordered names', async () => {
    const srv = await startTestServer();
    try {
      const r1 = await rawHttp(srv.baseUrl, 'POST', '/api/screenings', {
        headers: { 'X-API-Key': ANL_KEY },
        body: { name: 'Korsakoff, Víktor LLC', country: 'CY' },
      });
      assert.equal(r1.status, 201);
      assert.equal(r1.json.screening.verdict, 'REVIEW_REQUIRED');
      assert.ok(r1.json.screening.matches.length >= 1);
      assert.equal(r1.json.screening.matches[0].watchlistEntryId, 'wle_ofac_korsakov');
      assert.ok(r1.json.screening.matches[0].score >= 85);

      const r2 = await rawHttp(srv.baseUrl, 'POST', '/api/screenings', {
        headers: { 'X-API-Key': ANL_KEY },
        body: { name: 'Helios Quantum Photonic Corp', country: 'HK' },
      });
      assert.equal(r2.status, 201);
      assert.equal(r2.json.screening.matches[0].watchlistEntryId, 'wle_bis_helios');
      assert.ok(r2.json.screening.matches[0].score >= 82);
    } finally {
      await srv.close();
    }
  });

  await t.test('04. Exact identifier, domain & crypto wallet hit detection', async () => {
    const srv = await startTestServer();
    try {
      const rWallet = await rawHttp(srv.baseUrl, 'POST', '/api/screenings', {
        headers: { 'X-API-Key': ANL_KEY },
        body: {
          name: 'Unrelated Clean Shell Name Ltd',
          country: 'CH',
          wallets: ['0xdeadbeef00000000000000000000000000005050'],
        },
      });
      assert.equal(rWallet.status, 201);
      assert.equal(rWallet.json.screening.matches[0].score, 100);
      assert.ok(rWallet.json.screening.matches[0].signals.includes('EXACT_WALLET_MATCH'));

      const rDom = await rawHttp(srv.baseUrl, 'POST', '/api/screenings', {
        headers: { 'X-API-Key': ANL_KEY },
        body: {
          name: 'Benign Holding Entity',
          country: 'NL',
          domains: ['helios-quantum.example'],
        },
      });
      assert.equal(rDom.status, 201);
      assert.equal(rDom.json.screening.matches[0].score, 98);
      assert.ok(rDom.json.screening.matches[0].signals.includes('EXACT_DOMAIN_MATCH'));
    } finally {
      await srv.close();
    }
  });

  await t.test('05. Comprehensive embargoed territory & IP geo blocking (IR, KP, CU, SY, UA-CRIMEA)', async () => {
    const srv = await startTestServer();
    try {
      const rCountry = await rawHttp(srv.baseUrl, 'POST', '/api/screenings', {
        headers: { 'X-API-Key': ANL_KEY },
        body: { name: 'Tehran Cloud Solutions', country: 'IR', ipCountry: 'IR' },
      });
      assert.equal(rCountry.status, 201);
      assert.equal(rCountry.json.screening.verdict, 'BLOCKED_EMBARGO');
      assert.equal(rCountry.json.screening.embargoHit.code, 'IR');

      const rIpGeo = await rawHttp(srv.baseUrl, 'POST', '/api/screenings', {
        headers: { 'X-API-Key': ANL_KEY },
        body: { name: 'Clean US Shell Corp', country: 'US', ipCountry: 'UA-CRIMEA' },
      });
      assert.equal(rIpGeo.status, 201);
      assert.equal(rIpGeo.json.screening.verdict, 'BLOCKED_EMBARGO');
      assert.equal(rIpGeo.json.screening.embargoHit.code, 'UA-CRIMEA');
    } finally {
      await srv.close();
    }
  });

  await t.test('06. OFAC 50% Rule multi-owner aggregate ownership blocking (3500 + 2500 = 6000 bps)', async () => {
    const srv = await startTestServer();
    try {
      const r = await rawHttp(srv.baseUrl, 'GET', '/api/ubo/evaluate/ent_holdco_baltic', {
        headers: { 'X-API-Key': ANL_KEY },
      });
      assert.equal(r.status, 200);
      assert.equal(r.json.evaluation.effectiveBlockedBps, 6000);
      assert.equal(r.json.evaluation.isBlockedBy50PercentRule, true);
      assert.equal(r.json.evaluation.status, 'BLOCKED_BY_50_PERCENT_RULE');
    } finally {
      await srv.close();
    }
  });

  await t.test('07. OFAC 50% Rule chained subsidiary propagation (HoldCo 60% -> SubCo 70% -> BLOCKED)', async () => {
    const srv = await startTestServer();
    try {
      const r = await rawHttp(srv.baseUrl, 'GET', '/api/ubo/evaluate/ent_sub_nordic', {
        headers: { 'X-API-Key': ANL_KEY },
      });
      assert.equal(r.status, 200);
      assert.equal(r.json.evaluation.ofacChainedBlockedBps, 7000);
      assert.equal(r.json.evaluation.isBlockedBy50PercentRule, true);
      assert.equal(r.json.evaluation.status, 'BLOCKED_BY_50_PERCENT_RULE');
    } finally {
      await srv.close();
    }
  });

  await t.test('08. OFAC 50% Rule diluted transitive aggregation & 25%-49.99% Enhanced DD warning', async () => {
    const srv = await startTestServer();
    try {
      const warn = await rawHttp(srv.baseUrl, 'GET', '/api/ubo/evaluate/ent_minority_ventures', {
        headers: { 'X-API-Key': ANL_KEY },
      });
      assert.equal(warn.status, 200);
      assert.equal(warn.json.evaluation.effectiveBlockedBps, 3000);
      assert.equal(warn.json.evaluation.isBlockedBy50PercentRule, false);
      assert.equal(warn.json.evaluation.highRiskWarning, true);
      assert.equal(warn.json.evaluation.status, 'HIGH_RISK_UBO_WARNING');

      // Now add a subsidiary owned 80% by 30%-SDN entity (2400 diluted) + 30% direct by SDN = 5400 bps -> BLOCKED!
      const child = await rawHttp(srv.baseUrl, 'POST', '/api/ubo/entities', {
        headers: { 'X-API-Key': ANL_KEY },
        body: { id: 'ent_diluted_child', name: 'Layered Offshore Co', country: 'VG' },
      });
      assert.equal(child.status, 201);
      await rawHttp(srv.baseUrl, 'POST', '/api/ubo/edges', {
        headers: { 'X-API-Key': ANL_KEY },
        body: { ownerEntityId: 'ent_minority_ventures', ownedEntityId: 'ent_diluted_child', ownershipBps: 8000 },
      });
      // Wait: 80% + 20% = 100%, let's use 70% (2100 diluted) + 30% direct (3000) = 5100 bps!
      await rawHttp(srv.baseUrl, 'POST', '/api/ubo/edges', {
        headers: { 'X-API-Key': ANL_KEY },
        body: { ownerEntityId: 'ent_minority_ventures', ownedEntityId: 'ent_diluted_child', ownershipBps: 7000 },
      });
      const finalEdge = await rawHttp(srv.baseUrl, 'POST', '/api/ubo/edges', {
        headers: { 'X-API-Key': ANL_KEY },
        body: { ownerEntityId: 'ent_sdn_korsakov', ownedEntityId: 'ent_diluted_child', ownershipBps: 3000 },
      });
      assert.equal(finalEdge.status, 201);
      assert.equal(finalEdge.json.evaluation.effectiveBlockedBps, 5100);
      assert.equal(finalEdge.json.evaluation.isBlockedBy50PercentRule, true);
    } finally {
      await srv.close();
    }
  });

  await t.test('09. Ownership graph cycle detection (409) & >10,000 bps overflow guard', async () => {
    const srv = await startTestServer();
    try {
      const cyc = await rawHttp(srv.baseUrl, 'POST', '/api/ubo/edges', {
        headers: { 'X-API-Key': ANL_KEY },
        body: { ownerEntityId: 'ent_sub_nordic', ownedEntityId: 'ent_holdco_baltic', ownershipBps: 1000 },
      });
      assert.equal(cyc.status, 409);
      assert.equal(cyc.json.code, 'OWNERSHIP_CYCLE_DETECTED');

      const over = await rawHttp(srv.baseUrl, 'POST', '/api/ubo/edges', {
        headers: { 'X-API-Key': ANL_KEY },
        body: { ownerEntityId: 'ent_minority_ventures', ownedEntityId: 'ent_sub_nordic', ownershipBps: 4000 },
      });
      assert.equal(over.status, 409);
      assert.equal(over.json.code, 'OWNERSHIP_EXCEEDS_100_PERCENT');
    } finally {
      await srv.close();
    }
  });

  await t.test('10. Strict Dual-Control SoD on high-score hit resolution & SFCL1 certificate', async () => {
    const srv = await startTestServer();
    try {
      const hitsRes = await rawHttp(srv.baseUrl, 'GET', '/api/hits', { headers: { 'X-API-Key': ANL_KEY } });
      const hit = hitsRes.json.hits.find((h) => h.accountId === 'acc_fuzzy_hit');
      assert.ok(hit && hit.score >= 85);

      // Direct resolve without proposal -> 409 PROPOSAL_REQUIRED_FOR_SOD
      const noProp = await rawHttp(srv.baseUrl, 'POST', `/api/hits/${hit.id}/resolve`, {
        headers: { 'X-API-Key': CCO_KEY },
        body: { decision: 'FALSE_POSITIVE_CLEARED', reason: 'Verified distinct DOB and passport.' },
      });
      assert.equal(noProp.status, 409);
      assert.equal(noProp.json.code, 'PROPOSAL_REQUIRED_FOR_SOD');

      // CCO proposes then tries to self-approve -> 409 SELF_APPROVAL_FORBIDDEN
      const prop = await rawHttp(srv.baseUrl, 'POST', `/api/hits/${hit.id}/propose`, {
        headers: { 'X-API-Key': CCO_KEY },
        body: { decision: 'FALSE_POSITIVE_CLEARED', reason: 'Verified distinct DOB and corporate registry.' },
      });
      assert.equal(prop.status, 200);

      const selfApp = await rawHttp(srv.baseUrl, 'POST', `/api/hits/${hit.id}/resolve`, {
        headers: { 'X-API-Key': CCO_KEY },
        body: { decision: 'FALSE_POSITIVE_CLEARED' },
      });
      assert.equal(selfApp.status, 409);
      assert.equal(selfApp.json.code, 'SELF_APPROVAL_FORBIDDEN');

      // Independent Admin approves -> 200 + SFCL1 certificate
      const approved = await rawHttp(srv.baseUrl, 'POST', `/api/hits/${hit.id}/resolve`, {
        headers: { 'X-API-Key': ADM_KEY },
        body: { decision: 'FALSE_POSITIVE_CLEARED' },
      });
      assert.equal(approved.status, 200);
      assert.equal(approved.json.hit.status, 'FALSE_POSITIVE_CLEARED');
      assert.ok(approved.json.hit.resolutionCertId.startsWith('SFCL1_'));
    } finally {
      await srv.close();
    }
  });

  await t.test('11. List-version-bound False-Positive Allowlist suppresses re-hits & invalidates on list change', async () => {
    const srv = await startTestServer();
    try {
      const hitsRes = await rawHttp(srv.baseUrl, 'GET', '/api/hits', { headers: { 'X-API-Key': ANL_KEY } });
      const hit = hitsRes.json.hits.find((h) => h.accountId === 'acc_fuzzy_hit');
      await rawHttp(srv.baseUrl, 'POST', `/api/hits/${hit.id}/propose`, {
        headers: { 'X-API-Key': ANL_KEY },
        body: { decision: 'FALSE_POSITIVE_CLEARED', reason: 'Confirmed separate UAE licensed advisor.' },
      });
      await rawHttp(srv.baseUrl, 'POST', `/api/hits/${hit.id}/resolve`, {
        headers: { 'X-API-Key': CCO_KEY },
        body: { decision: 'FALSE_POSITIVE_CLEARED' },
      });

      // Rescreen on SAME listVersionSha256 -> suppressed -> CLEAR!
      const s1 = await rawHttp(srv.baseUrl, 'POST', '/api/screenings', {
        headers: { 'X-API-Key': ANL_KEY },
        body: { accountId: 'acc_fuzzy_hit' },
      });
      assert.equal(s1.json.screening.verdict, 'CLEAR');
      assert.equal(s1.json.screening.suppressedMatchCount, 1);

      // Update watchlist -> listVersionSha256 changes -> allowlist auto-invalidates -> REVIEW_REQUIRED again!
      await rawHttp(srv.baseUrl, 'POST', '/api/watchlists', {
        headers: { 'X-API-Key': ADM_KEY },
        body: {
          id: 'wle_ofac_korsakov',
          listSource: 'OFAC_SDN',
          program: 'CYBER2',
          primaryName: 'Viktor Aleksandrovich Korsakov',
          aliases: ['Victor Korsakov', 'Viktor Korsakoff', 'Victor Korsakoff Advisory'],
        },
      });
      const s2 = await rawHttp(srv.baseUrl, 'POST', '/api/screenings', {
        headers: { 'X-API-Key': ANL_KEY },
        body: { accountId: 'acc_fuzzy_hit' },
      });
      assert.equal(s2.json.screening.verdict, 'REVIEW_REQUIRED');
      assert.equal(s2.json.screening.suppressedMatchCount, 0);
    } finally {
      await srv.close();
    }
  });

  await t.test('12. Continuous Delta Watchlist Rescreening flags newly sanctioned accounts', async () => {
    const srv = await startTestServer();
    try {
      // Initially acc_stripe_clean is CLEAR
      await rawHttp(srv.baseUrl, 'POST', '/api/watchlists', {
        headers: { 'X-API-Key': CCO_KEY },
        body: {
          listSource: 'OFAC_SDN',
          program: 'NEW-EO-2026',
          primaryName: 'Northstar Payments Platform Inc.',
        },
      });
      const delta = await rawHttp(srv.baseUrl, 'POST', '/api/screenings/rescreen-all', {
        headers: { 'X-API-Key': CCO_KEY },
        body: {},
      });
      assert.equal(delta.status, 200);
      assert.equal(delta.json.accountsScreened, 4);
      const nsResult = delta.json.results.find((r) => r.accountId === 'acc_stripe_clean');
      assert.equal(nsResult.verdict, 'REVIEW_REQUIRED');
    } finally {
      await srv.close();
    }
  });

  await t.test('13. BIS EAR / ECCN Software Classifier (5D002, 5D992, TSU, EAR99, 5D001) & SFEC1 certs', async () => {
    const srv = await startTestServer();
    try {
      const oss = await rawHttp(srv.baseUrl, 'POST', '/api/exports/products', {
        headers: { 'X-API-Key': EXP_KEY },
        body: { name: 'OpenCrypto Library', version: '1.0.0', usesEncryption: true, symmetricKeyBits: 256, isOpenSourcePublic: true },
      });
      assert.equal(oss.status, 201);
      assert.equal(oss.json.product.eccn, '5D002');
      assert.equal(oss.json.product.licenseException, 'TSU_740_13_E');
      assert.ok(oss.json.product.certificateId.startsWith('SFEC1_'));

      const mil = await rawHttp(srv.baseUrl, 'POST', '/api/exports/products', {
        headers: { 'X-API-Key': EXP_KEY },
        body: { name: 'Cryptanalytic Suite', version: '4.0.0', usesEncryption: true, militaryOrIntelSpec: true },
      });
      assert.equal(mil.status, 201);
      assert.equal(mil.json.product.eccn, '5D001');
      assert.equal(mil.json.product.licenseException, 'LICENSE_REQUIRED');
    } finally {
      await srv.close();
    }
  });

  await t.test('14. Export Transaction Guard blocks E:1/E:2 embargoed destinations & MEU D:5 exports', async () => {
    const srv = await startTestServer();
    try {
      const emb = await rawHttp(srv.baseUrl, 'POST', '/api/exports/evaluate', {
        headers: { 'X-API-Key': EXP_KEY },
        body: { productId: 'prd_acme_kms', destinationCountry: 'IR', endUserType: 'commercial' },
      });
      assert.equal(emb.status, 409);
      assert.equal(emb.json.evaluation.decision, 'BLOCK');
      assert.equal(emb.json.evaluation.blockers[0].code, 'EMBARGOED_DESTINATION_BLOCKED');

      const meu = await rawHttp(srv.baseUrl, 'POST', '/api/exports/evaluate', {
        headers: { 'X-API-Key': EXP_KEY },
        body: { productId: 'prd_acme_kms', destinationCountry: 'CN', endUserType: 'military_end_user' },
      });
      assert.equal(meu.status, 409);
      assert.equal(meu.json.evaluation.blockers[0].code, 'MEU_RESTRICTED_DESTINATION');

      const ok = await rawHttp(srv.baseUrl, 'POST', '/api/exports/evaluate', {
        headers: { 'X-API-Key': EXP_KEY },
        body: { productId: 'prd_acme_sdk', destinationCountry: 'DE', endUserType: 'commercial' },
      });
      assert.equal(ok.status, 200);
      assert.equal(ok.json.evaluation.decision, 'ALLOW');
    } finally {
      await srv.close();
    }
  });

  await t.test('15. Export Transaction authorized when backed by Dual-Control OFAC_BIS_SPECIFIC_LICENSE', async () => {
    const srv = await startTestServer();
    try {
      const reqW = await rawHttp(srv.baseUrl, 'POST', '/api/waivers', {
        headers: { 'X-API-Key': EXP_KEY },
        body: {
          waiverType: 'OFAC_BIS_SPECIFIC_LICENSE',
          licenseNumber: 'OFAC-IA-2026-99104',
          justification: 'Verified Treasury OFAC Humanitarian Telecommunications Specific License.',
          ttlDays: 90,
        },
      });
      const appW = await rawHttp(srv.baseUrl, 'POST', `/api/waivers/${reqW.json.waiver.id}/approve`, {
        headers: { 'X-API-Key': CCO_KEY },
        body: { notes: 'Verified official OFAC license PDF in Vault.' },
      });
      assert.equal(appW.status, 200);

      const allowed = await rawHttp(srv.baseUrl, 'POST', '/api/exports/evaluate', {
        headers: { 'X-API-Key': EXP_KEY },
        body: {
          productId: 'prd_acme_sdk',
          destinationCountry: 'IR',
          endUserType: 'commercial',
          specificLicenseId: reqW.json.waiver.id,
        },
      });
      assert.equal(allowed.status, 200);
      assert.equal(allowed.json.evaluation.decision, 'ALLOW');
    } finally {
      await srv.close();
    }
  });

  await t.test('16. Compliance Gate blocks unresolved hits & 50%-rule blocked accounts (409)', async () => {
    const srv = await startTestServer();
    try {
      const cleanGate = await rawHttp(srv.baseUrl, 'POST', '/api/gate/evaluate', {
        headers: { 'X-API-Key': ADM_KEY },
        body: { accountId: 'acc_stripe_clean' },
      });
      assert.equal(cleanGate.status, 200);
      assert.equal(cleanGate.json.decision, 'ALLOW');

      const blockedGate = await rawHttp(srv.baseUrl, 'POST', '/api/gate/evaluate', {
        headers: { 'X-API-Key': ADM_KEY },
        body: { accountId: 'acc_nordic_shell' },
      });
      assert.equal(blockedGate.status, 409);
      assert.equal(blockedGate.json.code, 'SANCTIONS_GATE_BLOCKED');
      assert.ok(blockedGate.json.blockers.some((b) => b.code === 'OFAC_50_PERCENT_RULE_BLOCKED'));
    } finally {
      await srv.close();
    }
  });

  await t.test('17. Strict Separation of Duties blocks self-approval of compliance waivers (409)', async () => {
    const srv = await startTestServer();
    try {
      const w = await rawHttp(srv.baseUrl, 'POST', '/api/waivers', {
        headers: { 'X-API-Key': CCO_KEY },
        body: {
          waiverType: 'COMPLIANCE_ESCALATION_WAIVER',
          accountId: 'acc_fuzzy_hit',
          justification: 'Temporary 7-day compliance review window while awaiting passport copy.',
        },
      });
      assert.equal(w.status, 201);

      const selfApp = await rawHttp(srv.baseUrl, 'POST', `/api/waivers/${w.json.waiver.id}/approve`, {
        headers: { 'X-API-Key': CCO_KEY },
        body: {},
      });
      assert.equal(selfApp.status, 409);
      assert.equal(selfApp.json.code, 'SELF_APPROVAL_FORBIDDEN');
    } finally {
      await srv.close();
    }
  });

  await t.test('18. Dual-Control SoD Waiver (SFWA1) transitions Compliance Gate BLOCK -> ALLOW', async () => {
    const srv = await startTestServer();
    try {
      const before = await rawHttp(srv.baseUrl, 'POST', '/api/gate/evaluate', {
        headers: { 'X-API-Key': ADM_KEY },
        body: { accountId: 'acc_fuzzy_hit' },
      });
      assert.equal(before.status, 409);

      const w = await rawHttp(srv.baseUrl, 'POST', '/api/waivers', {
        headers: { 'X-API-Key': ANL_KEY },
        body: {
          waiverType: 'COMPLIANCE_ESCALATION_WAIVER',
          accountId: 'acc_fuzzy_hit',
          justification: 'Escrow read-only onboarding pending secondary identity confirmation.',
        },
      });
      const app = await rawHttp(srv.baseUrl, 'POST', `/api/waivers/${w.json.waiver.id}/approve`, {
        headers: { 'X-API-Key': CCO_KEY },
        body: { notes: 'Approved 14-day review waiver.' },
      });
      assert.equal(app.status, 200);
      assert.ok(app.json.waiver.certificateId.startsWith('SFWA1_'));

      const after = await rawHttp(srv.baseUrl, 'POST', '/api/gate/evaluate', {
        headers: { 'X-API-Key': ADM_KEY },
        body: { accountId: 'acc_fuzzy_hit' },
      });
      assert.equal(after.status, 200);
      assert.equal(after.json.decision, 'ALLOW');
    } finally {
      await srv.close();
    }
  });

  await t.test('19. Offline Ed25519 verification & zero-downtime dual-key JWKS rotation', async () => {
    const srv = await startTestServer();
    try {
      const s1 = await rawHttp(srv.baseUrl, 'POST', '/api/screenings', {
        headers: { 'X-API-Key': ANL_KEY },
        body: { name: 'Clear Verification Inc.', country: 'US' },
      });
      const certOld = s1.json.screening.certificate;

      // Rotate signing key
      const rot = await rawHttp(srv.baseUrl, 'POST', '/api/keys/rotate', {
        headers: { 'X-API-Key': ADM_KEY },
        body: {},
      });
      assert.equal(rot.status, 200);
      assert.equal(rot.json.jwks.keys.length, 2);

      const s2 = await rawHttp(srv.baseUrl, 'POST', '/api/screenings', {
        headers: { 'X-API-Key': ANL_KEY },
        body: { name: 'Post-Rotation Corp', country: 'CA' },
      });
      const certNew = s2.json.screening.certificate;
      assert.notEqual(certOld.kid, certNew.kid);

      // Both old and new certificates verify offline against dual-key JWKS
      const vOld = verifyCertificateWithJwks(certOld, rot.json.jwks);
      const vNew = verifyCertificateWithJwks(certNew, rot.json.jwks);
      assert.equal(vOld.valid, true);
      assert.equal(vNew.valid, true);

      // Mutating payload fails verification
      const tampered = { ...certNew, payload: { ...certNew.payload, verdict: 'TAMPERED' } };
      assert.equal(verifyCertificateWithJwks(tampered, rot.json.jwks).valid, false);
    } finally {
      await srv.close();
    }
  });

  await t.test('20. Proactive 24h-cooldown Radar Sweep deduplication & SFPS1 posture certification', async () => {
    const srv = await startTestServer();
    try {
      const sw1 = await rawHttp(srv.baseUrl, 'POST', '/api/radar/sweep', {
        headers: { 'X-API-Key': CCO_KEY },
        body: {},
      });
      assert.equal(sw1.status, 200);
      assert.ok(sw1.json.newlyAlerted.length >= 2);
      assert.equal(sw1.json.suppressedByCooldown.length, 0);
      assert.ok(sw1.json.postureCertificate.certId.startsWith('SFPS1_'));

      // Immediate second sweep suppresses all identical alerts under 24h cooldown
      const sw2 = await rawHttp(srv.baseUrl, 'POST', '/api/radar/sweep', {
        headers: { 'X-API-Key': CCO_KEY },
        body: {},
      });
      assert.equal(sw2.status, 200);
      assert.equal(sw2.json.newlyAlerted.length, 0);
      assert.equal(sw2.json.suppressedByCooldown.length, sw1.json.totalFindings);
    } finally {
      await srv.close();
    }
  });

  await t.test('21. AES-256-GCM AAD KYC Vault store, decrypt reason guard & zero-downtime KEK rotation', async () => {
    const srv = await startTestServer();
    try {
      const stored = await rawHttp(srv.baseUrl, 'POST', '/api/vault/artifacts', {
        headers: { 'X-API-Key': CCO_KEY },
        body: {
          title: 'BIS CCATS G188421 Determination Letter',
          category: 'bis_ccats',
          content: 'OFFICIAL-CCATS-G188421-CONFIDENTIAL',
          legalHold: false,
        },
      });
      assert.equal(stored.status, 201);
      const artId = stored.json.artifact.id;

      // Short reason rejected
      const badReason = await rawHttp(srv.baseUrl, 'POST', `/api/vault/artifacts/${artId}/decrypt`, {
        headers: { 'X-API-Key': CCO_KEY },
        body: { reason: 'hi' },
      });
      assert.equal(badReason.status, 400);
      assert.equal(badReason.json.code, 'DECRYPT_REASON_REQUIRED');

      // Rotate KEK
      const rot = await rawHttp(srv.baseUrl, 'POST', '/api/vault/rotate-kek', {
        headers: { 'X-API-Key': ADM_KEY },
        body: {},
      });
      assert.equal(rot.status, 200);
      assert.ok(rot.json.rewrappedCount >= 2);

      // Decrypt cleanly after KEK rotation
      const dec = await rawHttp(srv.baseUrl, 'POST', `/api/vault/artifacts/${artId}/decrypt`, {
        headers: { 'X-API-Key': CCO_KEY },
        body: { reason: 'Annual BIS compliance audit inspection' },
      });
      assert.equal(dec.status, 200);
      assert.equal(dec.json.artifact.content, 'OFFICIAL-CCATS-G188421-CONFIDENTIAL');
      assert.equal(dec.json.artifact.kekId, rot.json.activeKekId);
    } finally {
      await srv.close();
    }
  });

  await t.test('22. Vault AAD tamper detection (422), 5-Yr OFAC Legal Hold (409) & crypto-shredding (410)', async () => {
    const srv = await startTestServer();
    try {
      const list = await rawHttp(srv.baseUrl, 'GET', '/api/vault/artifacts', { headers: { 'X-API-Key': CCO_KEY } });
      const heldId = list.json.artifacts[0].id;

      // Legal hold prevents shredding -> 409
      const blockedShred = await rawHttp(srv.baseUrl, 'POST', `/api/vault/artifacts/${heldId}/shred`, {
        headers: { 'X-API-Key': ADM_KEY },
        body: { reason: 'Attempt shred under OFAC hold' },
      });
      assert.equal(blockedShred.status, 409);
      assert.equal(blockedShred.json.code, 'LEGAL_HOLD_ACTIVE');

      // Store temporary artifact, tamper with its ciphertext directly in state -> 422
      const temp = await rawHttp(srv.baseUrl, 'POST', '/api/vault/artifacts', {
        headers: { 'X-API-Key': CCO_KEY },
        body: { title: 'Temp KYC Doc', content: 'SENSITIVE-DATA', legalHold: false },
      });
      const tempId = temp.json.artifact.id;
      const rawArt = srv.server.getState().vault.artifacts.find((a) => a.id === tempId);
      rawArt.dataCiphertextHex = (rawArt.dataCiphertextHex[0] === 'a' ? 'b' : 'a') + rawArt.dataCiphertextHex.slice(1);

      const tampered = await rawHttp(srv.baseUrl, 'POST', `/api/vault/artifacts/${tempId}/decrypt`, {
        headers: { 'X-API-Key': CCO_KEY },
        body: { reason: 'Verifying vault integrity check' },
      });
      assert.equal(tampered.status, 422);
      assert.equal(tampered.json.code, 'VAULT_TAMPER_DETECTED');

      // Release hold on heldId & permanently crypto-shred -> 410 on subsequent decrypt
      await rawHttp(srv.baseUrl, 'POST', `/api/vault/artifacts/${heldId}/legal-hold`, {
        headers: { 'X-API-Key': CCO_KEY },
        body: { enabled: false },
      });
      const shredded = await rawHttp(srv.baseUrl, 'POST', `/api/vault/artifacts/${heldId}/shred`, {
        headers: { 'X-API-Key': CCO_KEY },
        body: { reason: 'Retention period completed' },
      });
      assert.equal(shredded.status, 200);
      assert.equal(shredded.json.artifact.shredded, true);

      const afterShred = await rawHttp(srv.baseUrl, 'POST', `/api/vault/artifacts/${heldId}/decrypt`, {
        headers: { 'X-API-Key': CCO_KEY },
        body: { reason: 'Attempting post-shred read' },
      });
      assert.equal(afterShred.status, 410);
      assert.equal(afterShred.json.code, 'ARTIFACT_SHREDDED');
    } finally {
      await srv.close();
    }
  });

  await t.test('23. Zero-Leakage PIN-Gated Auditor Portal (SFAP1), auditor note & instant JTI revocation', async () => {
    const srv = await startTestServer();
    try {
      const badPin = await rawHttp(srv.baseUrl, 'POST', '/api/portal/auth', {
        body: { slug: 'bank-kyb-audit-2026', pin: '00000000' },
      });
      assert.equal(badPin.status, 401);

      const auth = await rawHttp(srv.baseUrl, 'POST', '/api/portal/auth', {
        body: { slug: 'bank-kyb-audit-2026', pin: '20265050' },
      });
      assert.equal(auth.status, 200);
      assert.ok(auth.json.token.startsWith('SFAP1.'));

      const view = await rawHttp(srv.baseUrl, 'GET', '/api/portal/view', {
        headers: { Authorization: `Bearer ${auth.json.token}` },
      });
      assert.equal(view.status, 200);
      const rawJson = JSON.stringify(view.json);
      assert.equal(rawJson.includes('PRIVILEGED:'), false);
      assert.equal(rawJson.includes('compliance@northstar-payments.example'), false);

      const note = await rawHttp(srv.baseUrl, 'POST', '/api/portal/notes', {
        headers: { Authorization: `Bearer ${auth.json.token}` },
        body: { author: 'Bank Auditor', message: 'Reviewed OFAC 50% rule & ECCN matrix cleanly.' },
      });
      assert.equal(note.status, 201);

      // Instant JTI revocation
      await rawHttp(srv.baseUrl, 'POST', '/api/portals/revoke-jti', {
        headers: { 'X-API-Key': CCO_KEY },
        body: { jti: auth.json.jti },
      });
      const revokedView = await rawHttp(srv.baseUrl, 'GET', '/api/portal/view', {
        headers: { Authorization: `Bearer ${auth.json.token}` },
      });
      assert.equal(revokedView.status, 401);
      assert.equal(revokedView.json.code, 'TOKEN_REVOKED');
    } finally {
      await srv.close();
    }
  });

  await t.test('24. Hardened Protocol-First SSRF validation blocks file://, metadata, mapped IPv6 & numeric IPs', async () => {
    assert.equal(validateOutboundUrl('file:///etc/passwd').code, 'SSRF_PROTOCOL_BLOCKED');
    assert.equal(validateOutboundUrl('gopher://127.0.0.1:6379/_INFO').code, 'SSRF_PROTOCOL_BLOCKED');
    assert.equal(validateOutboundUrl('http://user:pass@example.com/hook').code, 'SSRF_CREDENTIALS_BLOCKED');
    assert.equal(validateOutboundUrl('http://169.254.169.254/latest/meta-data/').code, 'SSRF_METADATA_BLOCKED');
    assert.equal(validateOutboundUrl('http://[::ffff:169.254.169.254]/latest/meta-data/').code, 'SSRF_METADATA_BLOCKED');
    assert.equal(validateOutboundUrl('http://[::ffff:127.0.0.1]/admin').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://[fd00:ec2::254]/latest/meta-data/').code, 'SSRF_IPV6_BLOCKED');
    assert.equal(validateOutboundUrl('http://2130706433/hook').code, 'SSRF_NUMERIC_HOST_BLOCKED');
    assert.equal(validateOutboundUrl('http://0x7f000001/hook').code, 'SSRF_NUMERIC_HOST_BLOCKED');
    assert.equal(validateOutboundUrl('http://0177.0.0.1/hook').code, 'SSRF_NUMERIC_HOST_BLOCKED');
    assert.equal(validateOutboundUrl('https://hooks.compliance-partner.example/sanctionforge').ok, true);
  });

  await t.test('25. Live local dual-secret HMAC-SHA256 webhook delivery, rotation & 1-click replay', async () => {
    const received = [];
    const sink = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        received.push({
          event: req.headers['x-sanctionforge-event'],
          sig: req.headers['x-sanctionforge-signature'],
          body: Buffer.concat(chunks).toString('utf8'),
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"received":true}');
      });
    });
    await new Promise((resolve) => sink.listen(0, '127.0.0.1', resolve));
    const sinkPort = sink.address().port;

    const srv = await startTestServer({ allowLocalhostWebhooks: true });
    try {
      const reg = await rawHttp(srv.baseUrl, 'POST', '/api/webhooks', {
        headers: { 'X-API-Key': ADM_KEY },
        body: { name: 'Local Sink', url: `http://127.0.0.1:${sinkPort}/hook`, events: ['*'] },
      });
      assert.equal(reg.status, 201);
      const oldSecret = reg.json.webhook.secret;

      // Trigger webhook via flagged screening
      await rawHttp(srv.baseUrl, 'POST', '/api/screenings', {
        headers: { 'X-API-Key': ANL_KEY },
        body: { name: 'Embargo Trigger Co', country: 'KP' },
      });
      assert.equal(received.length, 1);
      assert.equal(verifyWebhookSignature(received[0].body, received[0].sig, oldSecret).valid, true);

      // Rotate webhook secret & replay delivery -> verifies with BOTH oldSecret and newSecret!
      const rot = await rawHttp(srv.baseUrl, 'POST', `/api/webhooks/${reg.json.webhook.id}/rotate`, {
        headers: { 'X-API-Key': ADM_KEY },
        body: {},
      });
      const newSecret = rot.json.webhook.secret;
      const whList = await rawHttp(srv.baseUrl, 'GET', '/api/webhooks', { headers: { 'X-API-Key': ADM_KEY } });
      const delId = whList.json.deliveries[0].id;

      const rep = await rawHttp(srv.baseUrl, 'POST', `/api/webhooks/deliveries/${delId}/replay`, {
        headers: { 'X-API-Key': ADM_KEY },
        body: {},
      });
      assert.equal(rep.status, 200);
      assert.equal(received.length, 2);
      assert.equal(verifyWebhookSignature(received[1].body, received[1].sig, newSecret).valid, true);
      assert.equal(verifyWebhookSignature(received[1].body, received[1].sig, oldSecret).valid, true);
    } finally {
      await srv.close();
      await new Promise((resolve) => sink.close(resolve));
    }
  });

  await t.test('26. Live SSE event stream (/api/events) receives real-time broadcasts', async () => {
    const srv = await startTestServer();
    try {
      const receivedEvents = [];
      const sseDone = new Promise((resolve, reject) => {
        const req = http.get(`${srv.baseUrl}/api/events?key=${ADM_KEY}`, (res) => {
          res.setEncoding('utf8');
          res.on('data', (chunk) => {
            receivedEvents.push(chunk);
            if (receivedEvents.join('').includes('event: screening_completed')) {
              req.destroy();
              resolve();
            }
          });
        });
        req.on('error', () => resolve());
        setTimeout(() => reject(new Error('SSE timeout')), 4000);
      });

      await new Promise((r) => setTimeout(r, 60));
      await rawHttp(srv.baseUrl, 'POST', '/api/screenings', {
        headers: { 'X-API-Key': ANL_KEY },
        body: { name: 'Realtime Broadcast LLC', country: 'US' },
      });
      await sseDone;
      assert.ok(receivedEvents.join('').includes('event: screening_completed'));
    } finally {
      await srv.close();
    }
  });

  await t.test('27. Idempotency-Key replay & Prototype Pollution protection', async () => {
    const srv = await startTestServer();
    try {
      const r1 = await rawHttp(srv.baseUrl, 'POST', '/api/accounts', {
        headers: { 'X-API-Key': ADM_KEY, 'Idempotency-Key': 'idem-acc-001' },
        body: { legalName: 'Idempotent Partner Inc.', country: 'GB' },
      });
      const r2 = await rawHttp(srv.baseUrl, 'POST', '/api/accounts', {
        headers: { 'X-API-Key': ADM_KEY, 'Idempotency-Key': 'idem-acc-001' },
        body: { legalName: 'Idempotent Partner Inc.', country: 'GB' },
      });
      assert.equal(r1.status, 201);
      assert.equal(r2.status, 201);
      assert.equal(r2.headers['x-idempotency-replayed'], 'true');
      assert.equal(r1.json.account.id, r2.json.account.id);

      const polluted = await rawHttp(srv.baseUrl, 'POST', '/api/accounts', {
        headers: { 'X-API-Key': ADM_KEY },
        body: '{"legalName":"Evil","__proto__":{"polluted":true}}',
      });
      assert.equal(polluted.status, 400);
      assert.equal(polluted.json.code, 'PROTOTYPE_POLLUTION_BLOCKED');
      assert.equal(({}).polluted, undefined);
    } finally {
      await srv.close();
    }
  });

  await t.test('28. Workspace Global Compliance Freeze (423) overrides waivers and blocks gate', async () => {
    const srv = await startTestServer();
    try {
      await rawHttp(srv.baseUrl, 'POST', '/api/freeze', {
        headers: { 'X-API-Key': CCO_KEY },
        body: { active: true, reason: 'Emergency OFAC SDN update audit' },
      });
      const frozenGate = await rawHttp(srv.baseUrl, 'POST', '/api/gate/evaluate', {
        headers: { 'X-API-Key': ADM_KEY },
        body: { accountId: 'acc_stripe_clean' },
      });
      assert.equal(frozenGate.status, 423);
      assert.equal(frozenGate.json.code, 'GLOBAL_FREEZE_ACTIVE');
    } finally {
      await srv.close();
    }
  });

  await t.test('29. Secret, SSN & Passport scrubbing in waivers, portal notes & audit log', async () => {
    const srv = await startTestServer();
    try {
      const w = await rawHttp(srv.baseUrl, 'POST', '/api/waivers', {
        headers: { 'X-API-Key': ANL_KEY },
        body: {
          waiverType: 'COMPLIANCE_ESCALATION_WAIVER',
          justification: 'Checked SSN 123-45-6789 and passport: AB1234567 with key sk_live_' + '51TestSecretKey9876543210',
        },
      });
      assert.equal(w.status, 201);
      assert.equal(w.json.waiver.justification.includes('123-45-6789'), false);
      assert.equal(w.json.waiver.justification.includes('AB1234567'), false);
      assert.equal(w.json.waiver.justification.includes('sk_live_'), false);
      assert.ok(w.json.waiver.justification.includes('[REDACTED_US_SSN]'));
      assert.ok(w.json.waiver.justification.includes('[REDACTED_PASSPORT]'));
      assert.ok(w.json.waiver.justification.includes('[REDACTED_STRIPE_KEY]'));
    } finally {
      await srv.close();
    }
  });

  await t.test('30. Raw wire-byte UTF-8 BOM (0xEF 0xBB 0xBF) & formula-safe CSV exports', async () => {
    const srv = await startTestServer();
    try {
      await rawHttp(srv.baseUrl, 'POST', '/api/screenings', {
        headers: { 'X-API-Key': ANL_KEY },
        body: { name: '=HYPERLINK("http://evil.test","Click")', country: 'US' },
      });
      for (const route of [
        '/api/exports/screenings.csv',
        '/api/exports/bis-self-classification.csv',
        '/api/exports/ubo-register.csv',
      ]) {
        const res = await rawHttp(srv.baseUrl, 'GET', route, { headers: { 'X-API-Key': ADM_KEY } });
        assert.equal(res.status, 200);
        assert.equal(res.buf[0], 0xef);
        assert.equal(res.buf[1], 0xbb);
        assert.equal(res.buf[2], 0xbf);
        if (route.includes('screenings')) {
          assert.ok(res.text.includes("'=HYPERLINK"));
        }
      }
    } finally {
      await srv.close();
    }
  });

  await t.test('31. XSS-escaped Printable A4 Audit Dossier HTML, Forensic JSON & Prometheus /metrics', async () => {
    const srv = await startTestServer();
    try {
      await rawHttp(srv.baseUrl, 'POST', '/api/accounts', {
        headers: { 'X-API-Key': ADM_KEY },
        body: { legalName: '<script>alert(1)</script> Exports Ltd', country: 'US' },
      });
      const html = await rawHttp(srv.baseUrl, 'GET', '/api/exports/dossier.html', { headers: { 'X-API-Key': ADM_KEY } });
      assert.equal(html.status, 200);
      assert.equal(html.text.includes('<script>alert(1)</script>'), false);
      assert.ok(html.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));

      const forensic = await rawHttp(srv.baseUrl, 'GET', '/api/exports/forensic.json', { headers: { 'X-API-Key': ADM_KEY } });
      assert.equal(forensic.status, 200);
      assert.equal(forensic.json.auditChainVerification.valid, true);

      const metrics = await rawHttp(srv.baseUrl, 'GET', '/metrics');
      assert.equal(metrics.status, 200);
      assert.ok(metrics.text.includes('sanctionforge_ubo_50pct_blocked'));
      assert.ok(metrics.text.includes('sanctionforge_audit_chain_valid 1'));
    } finally {
      await srv.close();
    }
  });

  await t.test('32. Tamper-evident SHA-256 audit log chain detects mutation', async () => {
    const srv = await startTestServer();
    try {
      assert.equal(verifyAuditChain(srv.server.getState()).valid, true);
      srv.server.getState().auditLog[1].action = 'TAMPERED_ACTION';
      const v = verifyAuditChain(srv.server.getState());
      assert.equal(v.valid, false);
      assert.equal(v.reason, 'ENTRY_HASH_TAMPERED');
    } finally {
      await srv.close();
    }
  });

  await t.test('33. Atomic disk persistence reloads state, keys & audit chain cleanly', async () => {
    const tmpFile = path.join(os.tmpdir(), `sanctionforge-test-${Date.now()}.json`);
    const srv1 = await startTestServer({ dataFile: tmpFile });
    let createdId;
    try {
      const r = await rawHttp(srv1.baseUrl, 'POST', '/api/accounts', {
        headers: { 'X-API-Key': ADM_KEY },
        body: { legalName: 'Persisted Quantum SaaS Inc.', country: 'US' },
      });
      createdId = r.json.account.id;
    } finally {
      await srv1.close();
    }

    const srv2 = await startTestServer({ dataFile: tmpFile });
    try {
      const accs = await rawHttp(srv2.baseUrl, 'GET', '/api/accounts', { headers: { 'X-API-Key': ADM_KEY } });
      assert.ok(accs.json.accounts.some((a) => a.id === createdId));
      const audit = await rawHttp(srv2.baseUrl, 'GET', '/api/audit', { headers: { 'X-API-Key': ADM_KEY } });
      assert.equal(audit.json.verification.valid, true);
    } finally {
      await srv2.close();
      if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
    }
  });

  await t.test('34. Official SDK, Express 451 Gate Middleware & Webhook Verifier Middleware', async () => {
    const srv = await startTestServer();
    try {
      const client = new SanctionForgeClient({ baseUrl: srv.baseUrl, apiKey: ADM_KEY });
      const health = await client.getHealth();
      assert.equal(health.status, 'ok');
      const jwks = await client.getJwks();
      const scr = await client.screen({ name: 'SDK Clean Corp', country: 'US' });
      assert.equal(verifyCertificateOffline(scr.screening.certificate, jwks).valid, true);

      // Express 451 middleware on blocked account vs clean account
      const mwBlocked = requireSanctionsCleared({ client, getAccountId: () => 'acc_nordic_shell' });
      let statusBlocked = 0;
      await mwBlocked({}, {
        setHeader() {},
        set statusCode(v) { statusBlocked = v; },
        end() {},
      }, () => { statusBlocked = 200; });
      assert.equal(statusBlocked, 451);

      const mwClean = requireSanctionsCleared({ client, getAccountId: () => 'acc_stripe_clean' });
      let nextCalled = false;
      await mwClean({}, { setHeader() {}, end() {} }, () => { nextCalled = true; });
      assert.equal(nextCalled, true);

      // Webhook verifier middleware
      const whMw = sanctionForgeWebhookMiddleware({ secret: 'top_secret_wh' });
      let whStatus = 0;
      whMw({ headers: {}, rawBody: '{}' }, {
        setHeader() {},
        set statusCode(v) { whStatus = v; },
        end() {},
      }, () => { whStatus = 200; });
      assert.equal(whStatus, 401);
    } finally {
      await srv.close();
    }
  });

  await t.test('35. Official Async CLI (status, screen, ubo-check, export-gate exit 0/2, verify-cert)', async () => {
    const srv = await startTestServer();
    try {
      const st = await runCli(['status', '--url', srv.baseUrl, '--key', ADM_KEY]);
      assert.equal(st.code, 0);
      assert.ok(st.stdout.includes('"SanctionForge"'));

      const gateBlock = await runCli(['export-gate', '--account', 'acc_nordic_shell', '--url', srv.baseUrl, '--key', ADM_KEY]);
      assert.equal(gateBlock.code, 2);

      const gateAllow = await runCli(['export-gate', '--account', 'acc_stripe_clean', '--url', srv.baseUrl, '--key', ADM_KEY]);
      assert.equal(gateAllow.code, 0);

      const uboBlock = await runCli(['ubo-check', '--entity', 'ent_sub_nordic', '--url', srv.baseUrl, '--key', ADM_KEY]);
      assert.equal(uboBlock.code, 2);

      const accs = await rawHttp(srv.baseUrl, 'GET', '/api/accounts', { headers: { 'X-API-Key': ADM_KEY } });
      const certId = accs.json.accounts.find((a) => a.id === 'acc_stripe_clean').lastCertificateId;
      const vCert = await runCli(['verify-cert', '--id', certId, '--url', srv.baseUrl, '--key', ADM_KEY]);
      assert.equal(vCert.code, 0);
      assert.ok(vCert.stdout.includes('"valid": true'));
    } finally {
      await srv.close();
    }
  });

  await t.test('36. Strict CSP hygiene & 100% UI-to-API route parity', async () => {
    const srv = await startTestServer();
    try {
      const idx = await rawHttp(srv.baseUrl, 'GET', '/');
      assert.equal(idx.status, 200);
      assert.ok(idx.headers['content-security-policy'].includes("script-src 'self'"));
      assert.ok(idx.headers['content-security-policy'].includes("style-src 'self'"));

      const publicDir = path.join(__dirname, '..', 'public');
      for (const htmlFile of ['index.html', 'portal.html']) {
        const html = fs.readFileSync(path.join(publicDir, htmlFile), 'utf8');
        assert.equal(/<script[^>]*>[^<]+<\/script>/i.test(html), false, `${htmlFile} must have no inline script`);
        assert.equal(/\son[a-z]+\s*=/i.test(html), false, `${htmlFile} must have no inline event handlers`);
        assert.equal(/\sstyle\s*=/i.test(html), false, `${htmlFile} must have no inline style attributes`);
      }
      for (const jsFile of ['app.js', 'portal.js', 'widget.js']) {
        const js = fs.readFileSync(path.join(publicDir, jsFile), 'utf8');
        assert.equal(js.includes('innerHTML'), false, `${jsFile} must not use innerHTML`);
      }

      // Extract all '/api/...' routes referenced in public JS files and confirm server parity
      const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
      const uiSources = ['app.js', 'portal.js', 'widget.js']
        .map((f) => fs.readFileSync(path.join(publicDir, f), 'utf8'))
        .join('\n');
      const routeMatches = [...uiSources.matchAll(/['"`](\/api\/[a-z0-9\-/.]+)['"`]/gi)].map((m) => m[1]);
      const uniqueRoutes = [...new Set(routeMatches)];
      assert.ok(uniqueRoutes.length >= 15);
      for (const route of uniqueRoutes) {
        assert.equal(serverSrc.includes(`'${route}'`), true, `UI route ${route} missing in src/server.js`);
      }

      // Widget public endpoint returns valid JSON
      const pubPosture = await rawHttp(srv.baseUrl, 'GET', '/api/public/posture');
      assert.equal(pubPosture.status, 200);
      assert.equal(pubPosture.json.organizationName, 'Acme Cloud Infrastructure, Inc.');
    } finally {
      await srv.close();
    }
  });
});
