// ScopeGuard — Comprehensive Commercial Automated Test Suite (Zero-Dependency node:test)

import { describe, it, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';

import {
  addBusinessDays,
  calculateChangeOrderFinancials,
  analyzeProjectScopeHealth,
  triageScopeRequest
} from '../src/scope-engine.js';
import {
  generatePortalToken,
  verifyPortalToken,
  createApprovalCertificate,
  verifyApprovalCertificate
} from '../src/crypto-portal.js';
import { createAuditEntry, verifyAuditChain, GENESIS_HASH } from '../src/audit-ledger.js';
import { signWebhookPayload, verifyWebhookSignature } from '../src/webhook-dispatcher.js';
import { createScopeGuardServer } from '../src/server.js';
import { ScopeGuardClient } from '../sdk/index.js';

const tempDirs = [];
function makeTempDataPath(name) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `scopeguard-${name}-`));
  tempDirs.push(dir);
  return path.join(dir, 'scopeguard-state.json');
}

after(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('ScopeGuard Core Domain Engine', () => {
  it('1. Calculates business-day schedule cascade (skipping weekends) & multi-item CO financials', () => {
    // 2026-12-04 is Friday -> +1 business day = Monday 2026-12-07; +5 business days = Friday 2026-12-11
    assert.equal(addBusinessDays('2026-12-04', 0), '2026-12-04');
    assert.equal(addBusinessDays('2026-12-04', 1), '2026-12-07');
    assert.equal(addBusinessDays('2026-12-04', 5), '2026-12-11');

    const fin = calculateChangeOrderFinancials({
      currency: 'USD',
      defaultHourlyRate: 150,
      rushLevel: 'priority', // 1.25x
      discountPct: 10,
      taxPct: 8,
      items: [
        { title: 'API Sync', billingType: 'hourly', quantity: 20, unitRate: 150 }, // 3000 base
        { title: 'Security Audit', billingType: 'fixed', quantity: 1, unitRate: 1000, estimatedHours: 6 } // 1000 base
      ]
    });

    // Base = 4000, Rush 1.25x -> +1000 = 5000, Discount 10% -> -500 = 4500, Tax 8% -> +360 = 4860
    assert.equal(fin.totalHours, 26);
    assert.equal(fin.baseSubtotal, 4000);
    assert.equal(fin.rushSurcharge, 1000);
    assert.equal(fin.discountAmount, 500);
    assert.equal(fin.taxAmount, 360);
    assert.equal(fin.grandTotal, 4860);
  });

  it('2. Triages incoming client requests accurately against SOW deliverables and explicit exclusions', () => {
    const project = {
      currency: 'USD',
      hourlyRate: 175,
      autoRequireApprovalAbove: 500,
      includedDeliverables: [
        'Marketing homepage hero section and pricing table layout',
        'Contact form submission email alert'
      ],
      exclusions: [
        'Enterprise SSO / SAML 2.0 authentication',
        'Multi-language localization (i18n) for European markets'
      ]
    };

    const explicitExcl = triageScopeRequest(project, {
      title: 'Add Okta SAML 2.0 SSO login',
      description: 'Need enterprise SSO authentication for pilot bank.',
      estimatedHours: 24
    });
    assert.equal(explicitExcl.classification, 'OUT_OF_SCOPE_EXPLICIT_EXCLUSION');
    assert.equal(explicitExcl.recommendedAction, 'CONVERT_TO_CHANGE_ORDER');
    assert.equal(explicitExcl.estimatedCost, 4200);

    const likelyOut = triageScopeRequest(project, {
      title: 'Build native iOS mobile companion app',
      description: 'Add push notifications and mobile dashboard.',
      estimatedHours: 40
    });
    assert.equal(likelyOut.classification, 'LIKELY_OUT_OF_SCOPE');
    assert.equal(likelyOut.recommendedAction, 'CONVERT_TO_CHANGE_ORDER');

    const inScope = triageScopeRequest(project, {
      title: 'Adjust pricing table layout spacing',
      description: 'Tweak spacing on the marketing homepage hero section and pricing table layout.',
      estimatedHours: 1.5
    });
    assert.equal(inScope.classification, 'IN_SCOPE');
    assert.equal(inScope.recommendedAction, 'ABSORB_WITH_LOG');
  });

  it('3. Computes agency Gross Margin Protection vs. Margin Erosion & Creep Risk Score', () => {
    const project = {
      id: 'prj_margin',
      currency: 'USD',
      contractValue: 50000,
      hourlyRate: 200,
      blendedCostRate: 80,
      estimatedHours: 250, // Internal cost $20,000 -> 60% baseline margin
      baselineEndDate: '2026-12-04',
      scopeCreepThresholdPct: 10
    };

    const approvedCo = {
      id: 'co_1',
      projectId: 'prj_margin',
      status: 'APPROVED',
      scheduleImpactDays: 3,
      financials: { grandTotal: 10000, totalHours: 50 }
    };
    const pendingReq = {
      id: 'req_1',
      projectId: 'prj_margin',
      status: 'TRIAGED',
      estimatedHours: 40, // $8,000 unbilled exposure (16% > 10% threshold)
      triage: { classification: 'OUT_OF_SCOPE_EXPLICIT_EXCLUSION' }
    };

    const health = analyzeProjectScopeHealth(project, [approvedCo], [pendingReq]);
    assert.equal(health.revisedContractValue, 60000);
    assert.equal(health.revisedEndDate, '2026-12-09');
    assert.equal(health.baselineMarginPct, 60);
    assert.equal(health.protectedMarginPct, 60);
    // If agency had absorbed 50h + 40h = 90h ($7,200 extra cost) on $50k baseline -> (50000 - 27200)/50000 = 45.6%
    assert.equal(health.erodedMarginIfAbsorbedPct, 45.6);
    assert.equal(health.marginPointsSaved, 14.4);
    assert.ok(health.riskScore >= 40, `Expected AT_RISK or CRITICAL score, got ${health.riskScore}`);
  });
});

describe('Cryptographic Magic Links, Certificates & SHA-256 Audit Chain', () => {
  it('4. Signs, verifies, rejects tampered & rejects expired HMAC-SHA256 portal tokens', () => {
    const secret = 'super-secret-portal-key-2026';
    const issued = generatePortalToken({ changeOrderId: 'co_abc', version: 2, expiresInDays: 7 }, secret);
    const ok = verifyPortalToken(issued.token, secret);
    assert.equal(ok.valid, true);
    assert.equal(ok.changeOrderId, 'co_abc');
    assert.equal(ok.version, 2);

    // Tamper signature
    const tampered = `${issued.token.slice(0, -4)}AAAA`;
    const badSig = verifyPortalToken(tampered, secret);
    assert.equal(badSig.valid, false);
    assert.equal(badSig.reason, 'INVALID_SIGNATURE');

    // Future time beyond expiry
    const expired = verifyPortalToken(issued.token, secret, Date.now() + 10 * 86400 * 1000);
    assert.equal(expired.valid, false);
    assert.equal(expired.reason, 'TOKEN_EXPIRED');
  });

  it('5. Detects tampering in both Approval Certificates and SHA-256 Hash-Chained Audit Ledger', () => {
    const cert = createApprovalCertificate({
      changeOrder: {
        id: 'co_99',
        code: 'CO-2026-099',
        version: 1,
        title: 'Extra API',
        scheduleImpactDays: 2,
        terms: 'Standard',
        financials: {
          currency: 'USD',
          grandTotal: 2400,
          totalHours: 16,
          items: [{ title: 'API', billingType: 'hourly', quantity: 16, unitRate: 150, lineTotal: 2400 }]
        }
      },
      project: { id: 'prj_1', name: 'Demo', clientName: 'Acme' },
      signerName: 'Alex Rivera',
      signerEmail: 'alex@acme.io',
      poNumber: 'PO-77'
    });

    assert.equal(verifyApprovalCertificate(cert).valid, true);
    const alteredCert = { ...cert, poNumber: 'PO-TAMPERED' };
    assert.equal(verifyApprovalCertificate(alteredCert).valid, false);

    // Audit chain verification + tamper detection
    const e1 = createAuditEntry(GENESIS_HASH, {
      eventType: 'PROJECT_CREATED',
      entityType: 'PROJECT',
      entityId: 'prj_1',
      summary: 'Created project'
    });
    const e2 = createAuditEntry(e1.entryHash, {
      eventType: 'CO_APPROVED',
      entityType: 'CHANGE_ORDER',
      entityId: 'co_99',
      summary: 'Client approved'
    });
    assert.equal(verifyAuditChain([e1, e2]).valid, true);

    const tamperedChain = [e1, { ...e2, summary: 'Tampered summary' }];
    const check = verifyAuditChain(tamperedChain);
    assert.equal(check.valid, false);
    assert.equal(check.brokenAtIndex, 1);
  });

  it('6. Signs and verifies HMAC-SHA256 webhooks via timing-safe verification', () => {
    const body = JSON.stringify({ event: 'change_order.approved', grandTotal: 4500 });
    const secret = 'whsec_test_123';
    const sig = signWebhookPayload(body, secret);
    assert.ok(sig.startsWith('sha256='));
    assert.equal(verifyWebhookSignature(body, sig, secret), true);
    assert.equal(ScopeGuardClient.verifyWebhookSignature(body, sig, secret), true);
    assert.equal(verifyWebhookSignature(body, sig, 'wrong-secret'), false);
    assert.equal(verifyWebhookSignature(`${body} `, sig, secret), false);
  });
});

describe('ScopeGuard Live HTTP API, 1-Click Client Portal, Webhooks & SDK Integration', () => {
  it('7. Enforces API key auth on agency endpoints while keeping public portal secured by magic token', async () => {
    const dataPath = makeTempDataPath('auth');
    const apiKey = 'sg_live_secret_987';
    const { server } = createScopeGuardServer({ dataPath, apiKey });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      // Health is public
      const healthRes = await fetch(`${baseUrl}/api/health`);
      assert.equal(healthRes.status, 200);

      // Dashboard blocked without API key
      const unauthRes = await fetch(`${baseUrl}/api/dashboard`);
      assert.equal(unauthRes.status, 401);

      // Dashboard succeeds with Bearer key
      const authRes = await fetch(`${baseUrl}/api/dashboard`, {
        headers: { Authorization: `Bearer ${apiKey}` }
      });
      assert.equal(authRes.status, 200);
      const dash = await authRes.json();
      assert.equal(dash.kpis.auditIntegrityValid, true);
      assert.ok(dash.projects.length >= 3);
    } finally {
      server.close();
    }
  });

  it('8. Runs full end-to-end flow via SDK + Live Webhook Receiver + Revision Version Invalidation + Exports', async () => {
    // Spin up a local webhook receiver to verify real HMAC-signed webhook delivery
    const receivedWebhooks = [];
    const webhookSecret = 'whsec_live_verify_2026';
    const webhookServer = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const rawBody = Buffer.concat(chunks).toString('utf8');
        receivedWebhooks.push({
          event: req.headers['x-scopeguard-event'],
          signature: req.headers['x-scopeguard-signature'],
          rawBody,
          verified: ScopeGuardClient.verifyWebhookSignature(
            rawBody,
            req.headers['x-scopeguard-signature'],
            webhookSecret
          )
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"ok":true}');
      });
    });
    await new Promise((resolve) => webhookServer.listen(0, '127.0.0.1', resolve));
    const whPort = webhookServer.address().port;

    const dataPath = makeTempDataPath('e2e');
    const apiKey = 'sg_sdk_test_key';
    const { server } = createScopeGuardServer({ dataPath, apiKey });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;
    const baseUrl = `http://127.0.0.1:${port}`;

    const sdk = new ScopeGuardClient({ baseUrl, apiKey });

    try {
      // Configure webhook endpoint
      await sdk.updateSettings({
        agencyName: 'Apex Creative Labs',
        webhookUrl: `http://127.0.0.1:${whPort}/hooks/scopeguard`,
        webhookSecret
      });

      // 1. Register new project SOW baseline
      const project = await sdk.createProject({
        name: 'Horizon AI — Billing Console',
        clientName: 'Horizon AI Inc.',
        clientContactName: 'Priya Nair',
        clientContactEmail: 'priya@horizonai.dev',
        currency: 'USD',
        contractValue: 60000,
        hourlyRate: 180,
        blendedCostRate: 75,
        estimatedHours: 330,
        baselineEndDate: '2026-12-18',
        includedDeliverables: ['Stripe subscription dashboard', 'Invoice PDF viewer'],
        exclusions: ['Multi-entity tax automation and NetSuite ERP connector']
      });
      assert.equal(project.clientName, 'Horizon AI Inc.');

      // 2. Log client scope creep request -> triage detects explicit exclusion
      const reqItem = await sdk.logScopeRequest({
        projectId: project.id,
        title: 'Add NetSuite ERP connector & multi-entity tax automation',
        description: 'Finance VP requested direct NetSuite ERP sync for EU and US entities.',
        estimatedHours: 30,
        sourceChannel: 'Slack #horizon-billing'
      });
      assert.equal(reqItem.triage.classification, 'OUT_OF_SCOPE_EXPLICIT_EXCLUSION');

      // 3. 1-Click Convert triaged request to Draft Change Order
      const draftCo = await sdk.convertRequestToChangeOrder(reqItem.id, {
        scheduleImpactDays: 5,
        rushLevel: 'priority'
      });
      assert.equal(draftCo.status, 'DRAFT');
      assert.equal(draftCo.version, 1);
      // 30h * $180 = $5400 * 1.25 priority = $6750
      assert.equal(draftCo.financials.grandTotal, 6750);

      // 4. Send v1 magic link
      const sentV1 = await sdk.sendChangeOrder(draftCo.id);
      assert.ok(sentV1.portalToken.startsWith('sg1.'));
      assert.equal(sentV1.changeOrder.status, 'SENT');

      // 5. Client views portal v1 -> MUST NOT leak internal agency blendedCostRate!
      const portalV1 = await sdk.getPortalView(sentV1.portalToken);
      assert.equal(portalV1.canRespond, true);
      assert.equal(portalV1.project.blendedCostRate, undefined);
      assert.equal(portalV1.impactComparison.beforeContractValue, 60000);
      assert.equal(portalV1.impactComparison.afterContractValue, 66750);
      assert.equal(portalV1.impactComparison.afterEndDate, '2026-12-25');

      // 6. Client requests revision on v1
      const revRes = await sdk.respondToPortal(sentV1.portalToken, {
        action: 'request_revision',
        signerName: 'Priya Nair',
        signerEmail: 'priya@horizonai.dev',
        comment: 'Can we drop rush priority back to standard rate to keep it at $5,400?'
      });
      assert.equal(revRes.status, 'REVISION_REQUESTED');

      // 7. Agency revises CO to v2 (standard rate) -> invalidates v1 link!
      const revisedCo = await sdk.reviseChangeOrder(draftCo.id, {
        rushLevel: 'standard',
        scheduleImpactDays: 6
      });
      assert.equal(revisedCo.version, 2);
      assert.equal(revisedCo.financials.grandTotal, 5400);

      // Confirm v1 link is now rejected with 410 TOKEN_SUPERSEDED
      await assert.rejects(
        () => sdk.getPortalView(sentV1.portalToken),
        (err) => err.status === 410 && err.code === 'TOKEN_SUPERSEDED'
      );

      // 8. Re-issue v2 magic link and Client 1-Click Approves & E-Signs!
      const sentV2 = await sdk.sendChangeOrder(draftCo.id);
      const approveRes = await sdk.respondToPortal(sentV2.portalToken, {
        action: 'approve',
        signerName: 'Priya Nair',
        signerEmail: 'priya@horizonai.dev',
        signerTitle: 'VP Engineering',
        poNumber: 'PO-HAI-902',
        comment: 'Standard tier approved — proceed!'
      });
      assert.equal(approveRes.status, 'APPROVED');
      assert.ok(approveRes.approvalCertificate.certificateId.startsWith('CERT-'));
      assert.equal(verifyApprovalCertificate(approveRes.approvalCertificate).valid, true);

      // Duplicate submission rejected with 409 Conflict
      await assert.rejects(
        () =>
          sdk.respondToPortal(sentV2.portalToken, {
            action: 'decline',
            signerName: 'Priya Nair',
            signerEmail: 'priya@horizonai.dev'
          }),
        (err) => err.status === 409
      );

      // 9. Verify Project Baseline Updated (Revised Contract Value + Revised End Date)
      const updatedProject = await sdk.getProject(project.id);
      assert.equal(updatedProject.health.revisedContractValue, 65400);
      assert.equal(updatedProject.health.approvedImpactDays, 6);
      // 2026-12-18 (Fri) + 6 business days = 2026-12-28 (Mon)
      assert.equal(updatedProject.health.revisedEndDate, '2026-12-28');

      // 10. Verify SHA-256 Audit Integrity + All Certificates
      const verification = await sdk.verifyAudit();
      assert.equal(verification.valid, true);
      assert.equal(verification.certificatesValid, true);
      assert.ok(verification.certificatesChecked >= 3);

      // 11. Verify Real Signed Webhooks were delivered and cryptographically verified
      assert.ok(receivedWebhooks.length >= 3);
      assert.ok(receivedWebhooks.every((w) => w.verified === true));
      assert.ok(receivedWebhooks.some((w) => w.event === 'change_order.approved'));

      // 12. Verify Printable Addendum HTML, Raw UTF-8 BOM CSV, and Project Audit Bundle JSON
      const docRes = await fetch(`${baseUrl}/api/change-orders/${draftCo.id}/document`, {
        headers: { 'X-API-Key': apiKey }
      });
      assert.equal(docRes.status, 200);
      const docHtml = await docRes.text();
      assert.ok(docHtml.includes('DIGITALLY APPROVED'));
      assert.ok(docHtml.includes(approveRes.approvalCertificate.certificateId));
      assert.ok(docHtml.includes('PO-HAI-902'));

      const csvRes = await fetch(`${baseUrl}/api/reports/export.csv`, {
        headers: { 'X-API-Key': apiKey }
      });
      assert.equal(csvRes.status, 200);
      const csvBuf = Buffer.from(await csvRes.arrayBuffer());
      // Assert raw EF BB BF UTF-8 BOM bytes for Microsoft Excel compatibility
      assert.equal(csvBuf[0], 0xef);
      assert.equal(csvBuf[1], 0xbb);
      assert.equal(csvBuf[2], 0xbf);
      assert.ok(csvBuf.toString('utf8').includes('PO-HAI-902'));

      const bundle = await sdk.getProjectAuditBundle(project.id);
      assert.equal(bundle.ledgerVerification.valid, true);
      assert.ok(bundle.projectAuditEvents.length >= 5);
    } finally {
      server.close();
      webhookServer.close();
    }
  });

  it('9. Handles Client Decline flow (baseline stays locked) and serves Agency UI & Client Portal HTML assets', async () => {
    const dataPath = makeTempDataPath('decline-ui');
    const { server } = createScopeGuardServer({ dataPath });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;
    const baseUrl = `http://127.0.0.1:${port}`;
    const sdk = new ScopeGuardClient({ baseUrl });

    try {
      // Static Agency UI & assets
      const uiRes = await fetch(`${baseUrl}/`);
      assert.equal(uiRes.status, 200);
      assert.ok((await uiRes.text()).includes('ScopeGuard'));

      const project = await sdk.createProject({
        name: 'Nova Brand Site',
        clientName: 'Nova Labs',
        clientContactName: 'Sam Chen',
        clientContactEmail: 'sam@novalabs.io',
        contractValue: 25000,
        hourlyRate: 150,
        estimatedHours: 160,
        baselineEndDate: '2026-12-18'
      });

      const co = await sdk.createChangeOrder({
        projectId: project.id,
        title: 'Custom 3D WebGL Mascot',
        scheduleImpactDays: 4,
        items: [{ title: '3D Modeling & Shader', billingType: 'fixed', quantity: 1, unitRate: 4500, estimatedHours: 24 }]
      });
      const sent = await sdk.sendChangeOrder(co.id);

      // Client Portal HTML route serves cleanly
      const portalHtmlRes = await fetch(`${baseUrl}${sent.portalPath}`);
      assert.equal(portalHtmlRes.status, 200);
      assert.ok((await portalHtmlRes.text()).includes('Change Order Approval Portal'));

      // Client declines change order -> original SOW value and delivery date stay unchanged
      const declined = await sdk.respondToPortal(sent.portalToken, {
        action: 'decline',
        signerName: 'Sam Chen',
        signerEmail: 'sam@novalabs.io',
        comment: 'Let us defer 3D mascot to Phase 2.'
      });
      assert.equal(declined.status, 'DECLINED');

      const refreshedProject = await sdk.getProject(project.id);
      assert.equal(refreshedProject.health.revisedContractValue, 25000);
      assert.equal(refreshedProject.health.revisedEndDate, '2026-12-18');
      assert.equal(refreshedProject.health.declinedChangeOrderCount, 1);
    } finally {
      server.close();
    }
  });

  it('10. Neutralizes Excel formula injection in CSV export and rejects path traversal on static files', async () => {
    const dataPath = makeTempDataPath('security');
    const { server } = createScopeGuardServer({ dataPath });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;
    const baseUrl = `http://127.0.0.1:${port}`;
    const sdk = new ScopeGuardClient({ baseUrl });

    try {
      const project = await sdk.createProject({
        name: '=HYPERLINK("http://evil.test")',
        clientName: 'Security Audit Co',
        contractValue: 10000,
        hourlyRate: 100,
        estimatedHours: 100
      });
      await sdk.createChangeOrder({
        projectId: project.id,
        title: '+CMD("calc")',
        items: [{ title: 'Audit Item', billingType: 'hourly', quantity: 5, unitRate: 100 }]
      });

      const csvText = await sdk.exportCsv();
      assert.ok(csvText.includes(`'=HYPERLINK`));
      assert.ok(csvText.includes(`'+CMD`));

      const travRes = await fetch(`${baseUrl}/..%2Fpackage.json`);
      assert.ok([403, 404].includes(travRes.status));
    } finally {
      server.close();
    }
  });
});
