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

const { createProposalForgeServer } = require('../src/server');
const {
  sanitizeObject,
  assertSafeWebhookUrl,
  verifyAuditChain,
  csvSafeCell
} = require('../src/security');
const { computeOptionTotals } = require('../src/cpq-engine');
const { renderTemplateString } = require('../src/catalog-engine');
const {
  ProposalForgeClient,
  verifyAcceptanceCertificateOffline,
  verifyWebhookSignature,
  webhookVerifierMiddleware,
  proposalWidgetMiddleware
} = require('../sdk/index');

const ADMIN_KEY = 'pfg_adm_demo_master_key_2026_proposalforge';
const REP_KEY = 'pfg_rep_demo_sales_key_2026_proposalforge';
const OBS_KEY = 'pfg_obs_demo_readonly_key_2026_proposalforge';

async function startTempServer(extraOpts = {}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'proposalforge-test-'));
  const dataPath = path.join(tmpDir, 'state.json');
  const app = createProposalForgeServer({
    dataPath,
    allowLocalhostWebhooks: true,
    ...extraOpts
  });
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const { port } = app.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  return {
    app,
    baseUrl,
    tmpDir,
    dataPath,
    async cleanup() {
      await app.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  };
}

async function reqJson(baseUrl, route, { method = 'GET', headers = {}, body = null } = {}) {
  const res = await fetch(`${baseUrl}${route}`, {
    method,
    headers: {
      ...(body !== null ? { 'Content-Type': 'application/json' } : {}),
      ...headers
    },
    body: body !== null ? JSON.stringify(body) : undefined
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { json = null; }
  return { status: res.status, headers: res.headers, json, text };
}

test('01. Health endpoint, Ed25519 JWKS discovery & Prometheus metrics exposition', async () => {
  const ctx = await startTempServer();
  try {
    const h = await reqJson(ctx.baseUrl, '/health');
    assert.equal(h.status, 200);
    assert.equal(h.json.service, 'proposalforge');
    assert.ok(h.json.proposals >= 4);
    assert.ok(h.json.catalogItems >= 6);

    const jwks = await reqJson(ctx.baseUrl, '/.well-known/proposalforge-keys.json');
    assert.equal(jwks.status, 200);
    assert.ok(Array.isArray(jwks.json.keys) && jwks.json.keys.length >= 1);
    assert.equal(jwks.json.keys[0].crv, 'Ed25519');
    assert.equal(jwks.json.keys[0].alg, 'EdDSA');

    const metrics = await fetch(`${ctx.baseUrl}/metrics`);
    assert.equal(metrics.status, 200);
    const body = await metrics.text();
    assert.match(body, /proposalforge_proposals_total\{status="accepted"\}/);
    assert.match(body, /proposalforge_won_tcv_cents/);
    assert.match(body, /proposalforge_audit_entries_total/);
  } finally {
    await ctx.cleanup();
  }
});

test('02. Prototype-pollution defense & SSRF Guard (IPv4, IPv6, IPv4-mapped IPv6, IMDS)', () => {
  const dirty = JSON.parse('{"title":"Deal","__proto__":{"polluted":true},"nested":{"constructor":{"x":1},"ok":7}}');
  const clean = sanitizeObject(dirty);
  assert.equal(({}).polluted, undefined);
  assert.equal(clean.nested.ok, 7);
  assert.equal(Object.prototype.hasOwnProperty.call(clean, '__proto__'), false);

  const blocked = [
    'http://127.0.0.1:8080/hook',
    'http://localhost/hook',
    'http://169.254.169.254/latest/meta-data/',
    'http://10.0.0.5/internal',
    'http://172.16.0.9/admin',
    'http://192.168.1.10/hook',
    'http://[::1]/hook',
    'http://[::ffff:169.254.169.254]/latest',
    'http://[::ffff:a9fe:a9fe]/latest',
    'http://metadata.google.internal/computeMetadata/v1/',
    'ftp://example.com/hook'
  ];
  for (const url of blocked) {
    assert.throws(() => assertSafeWebhookUrl(url), /SSRF|http or https|Invalid/);
  }
  assert.equal(assertSafeWebhookUrl('https://hooks.crm.example.com/events'), 'https://hooks.crm.example.com/events');
});

test('03. Zero-eval template merge tags safely block prototype traversal', () => {
  const ctx = { client: { company: 'NovaCorp', name: 'Alex' } };
  const rendered = renderTemplateString(
    'Hello {{client.name}} at {{client.company}} [{{client.__proto__.toString}}][{{constructor.name}}]',
    ctx
  );
  assert.equal(rendered, 'Hello Alex at NovaCorp [][]');
});

test('04. Exact integer-cent CPQ pricing math, volume tiers, optional add-ons, ACV/TCV & margin', () => {
  const opt = {
    id: 'opt_scale',
    name: 'Scale',
    discountBps: 500, // 5% quote-level discount
    discountCents: 0,
    items: [
      {
        id: 'li1',
        sku: 'SEAT',
        name: 'Enterprise Seat',
        billingCycle: 'monthly',
        unitLabel: 'seat',
        unitPriceCents: 10000, // $100/mo
        unitCostCents: 2000, // $20/mo
        qty: 50, // triggers 20% volume tier (2000 bps)
        minQty: 1,
        maxQty: 500,
        optional: false,
        selected: true,
        volumeTiers: [
          { minQty: 20, discountBps: 1000 },
          { minQty: 50, discountBps: 2000 }
        ]
      },
      {
        id: 'li2',
        sku: 'ONBOARD',
        name: 'White-Glove Setup',
        billingCycle: 'one_time',
        unitLabel: 'pack',
        unitPriceCents: 200000, // $2,000 one-time
        unitCostCents: 100000, // $1,000 cost
        qty: 1,
        optional: true,
        selected: true,
        volumeTiers: []
      },
      {
        id: 'li3',
        sku: 'SKIP',
        name: 'Unselected Add-On',
        billingCycle: 'monthly',
        unitLabel: 'pack',
        unitPriceCents: 50000,
        unitCostCents: 5000,
        qty: 1,
        optional: true,
        selected: false,
        volumeTiers: []
      }
    ]
  };

  const res = computeOptionTotals(opt, { contractTermMonths: 12, taxBps: 1000 });
  // Seats: 50 * $100 = $5,000/mo list -> 20% volume discount => $4,000/mo net -> 12 mo = $48,000 (4800000 cents)
  // Setup: $2,000 (200000 cents). Unselected add-on excluded!
  // Pre-quote net TCV = 5,000,000 cents. 5% option discount = 250,000 cents => subtotal = 4,750,000 cents.
  // Tax 10% = 475,000 cents => grandTotal = 5,225,000 cents.
  // Total cost = 50 * 2000 * 12 + 100000 = 1,300,000 cents. Gross profit = 3,450,000 cents.
  assert.equal(res.subtotalTcvCents, 4750000);
  assert.equal(res.taxCents, 475000);
  assert.equal(res.grandTotalTcvCents, 5225000);
  assert.equal(res.totalCostCents, 1300000);
  assert.equal(res.grossProfitCents, 3450000);
  assert.equal(res.marginBps, Math.round((3450000 * 10000) / 4750000));
  assert.equal(res.optionalAvailableCount, 2);
  assert.equal(res.optionalSelectedCount, 1);
});

test('05. Product catalog CRUD, duplicate SKU protection & public_portal zero cost leakage', async () => {
  const ctx = await startTempServer();
  try {
    const create = await reqJson(ctx.baseUrl, '/api/catalog', {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {
        sku: 'AI-COPILOT',
        name: 'AI Copilot Module',
        billingCycle: 'monthly',
        unitPriceCents: 3500,
        unitCostCents: 800,
        allowOptional: true
      }
    });
    assert.equal(create.status, 201);
    assert.equal(create.json.item.sku, 'AI-COPILOT');

    const dup = await reqJson(ctx.baseUrl, '/api/catalog', {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { sku: 'AI-COPILOT', name: 'Duplicate' }
    });
    assert.equal(dup.status, 409);
    assert.equal(dup.json.code, 'DUPLICATE_SKU');

    // Mint public_portal key and verify unitCostCents is stripped
    const pubKeyRes = await reqJson(ctx.baseUrl, '/api/keys', {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { name: 'Public Catalog', role: 'public_portal' }
    });
    assert.equal(pubKeyRes.status, 201);

    const pubList = await reqJson(ctx.baseUrl, '/api/catalog', {
      headers: { 'X-API-Key': pubKeyRes.json.secretKey }
    });
    assert.equal(pubList.status, 200);
    for (const item of pubList.json.items) {
      assert.equal(item.unitCostCents, undefined);
      assert.equal(item.internalNotes, undefined);
    }
  } finally {
    await ctx.cleanup();
  }
});

test('06. Content blocks & templates CRUD + template instantiation with variable interpolation', async () => {
  const ctx = await startTempServer();
  try {
    const blk = await reqJson(ctx.baseUrl, '/api/blocks', {
      method: 'POST',
      headers: { 'X-API-Key': REP_KEY },
      body: {
        title: 'Custom SLA',
        category: 'security',
        body: 'Dedicated SLA for {{client.company}}.'
      }
    });
    assert.equal(blk.status, 201);

    const catRes = await reqJson(ctx.baseUrl, '/api/catalog', { headers: { 'X-API-Key': REP_KEY } });
    const skuId = catRes.json.items[0].id;

    const tpl = await reqJson(ctx.baseUrl, '/api/templates', {
      method: 'POST',
      headers: { 'X-API-Key': REP_KEY },
      body: {
        name: 'Custom Quick Template',
        contractTermMonths: 12,
        sections: [{ id: 's1', title: 'Overview for {{client.company}}', body: 'Prepared for {{client.name}}.' }],
        pricingOptions: [{ id: 'o1', name: 'Standard', items: [{ catalogId: skuId, qty: 10 }] }]
      }
    });
    assert.equal(tpl.status, 201);

    const prop = await reqJson(ctx.baseUrl, '/api/proposals', {
      method: 'POST',
      headers: { 'X-API-Key': REP_KEY },
      body: {
        templateId: tpl.json.template.id,
        clientCompany: 'Orbit Robotics',
        clientName: 'Mia Sato',
        clientEmail: 'mia@orbit.example'
      }
    });
    assert.equal(prop.status, 201);
    assert.equal(prop.json.proposal.sections[0].title, 'Overview for Orbit Robotics');
    assert.equal(prop.json.proposal.sections[0].body, 'Prepared for Mia Sato.');
  } finally {
    await ctx.cleanup();
  }
});

test('07. Live CPQ pricing preview endpoint evaluates margin guardrails accurately', async () => {
  const ctx = await startTempServer();
  try {
    const res = await reqJson(ctx.baseUrl, '/api/proposals/preview-pricing', {
      method: 'POST',
      headers: { 'X-API-Key': REP_KEY },
      body: {
        contractTermMonths: 12,
        taxBps: 500,
        pricingOptions: [
          {
            id: 'opt_low_margin',
            name: 'Aggressive Discount',
            discountBps: 3000,
            items: [{ name: 'Consulting', billingCycle: 'monthly', unitPriceCents: 100000, unitCostCents: 55000, qty: 1 }]
          }
        ]
      }
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.pricing.guardrails.requiresApproval, true);
    const codes = res.json.pricing.guardrails.approvalReasons.map((r) => r.code);
    assert.ok(codes.includes('MARGIN_BELOW_FLOOR'));
    assert.ok(codes.includes('DISCOUNT_EXCEEDS_REP_LIMIT'));
  } finally {
    await ctx.cleanup();
  }
});

test('08. Margin Floor & Discount Guardrail blocks sending until Admin approves Deal Desk exception', async () => {
  const ctx = await startTempServer();
  try {
    const created = await reqJson(ctx.baseUrl, '/api/proposals', {
      method: 'POST',
      headers: { 'X-API-Key': REP_KEY },
      body: {
        title: 'Low Margin Strategic Deal',
        clientCompany: 'Titan Corp',
        clientName: 'Sam',
        clientEmail: 'sam@titan.example',
        pricingOptions: [
          {
            id: 'opt_1',
            name: 'Discounted Tier',
            discountBps: 2500,
            items: [{ name: 'Managed Pod', billingCycle: 'monthly', unitPriceCents: 100000, unitCostCents: 60000, qty: 1 }]
          }
        ]
      }
    });
    assert.equal(created.status, 201);
    const propId = created.json.proposal.id;

    // Attempt to send directly -> MUST be blocked with 409 APPROVAL_REQUIRED
    const blockedSend = await reqJson(ctx.baseUrl, `/api/proposals/${propId}/send`, {
      method: 'POST',
      headers: { 'X-API-Key': REP_KEY },
      body: {}
    });
    assert.equal(blockedSend.status, 409);
    assert.equal(blockedSend.json.code, 'APPROVAL_REQUIRED');

    // Rep requests approval
    const reqApp = await reqJson(ctx.baseUrl, `/api/proposals/${propId}/request-approval`, {
      method: 'POST',
      headers: { 'X-API-Key': REP_KEY },
      body: { notes: 'Strategic multi-year expansion potential' }
    });
    assert.equal(reqApp.status, 200);
    assert.equal(reqApp.json.proposal.status, 'pending_approval');

    // Rep CANNOT self-approve (403 Forbidden)
    const selfApp = await reqJson(ctx.baseUrl, `/api/proposals/${propId}/approve`, {
      method: 'POST',
      headers: { 'X-API-Key': REP_KEY },
      body: {}
    });
    assert.equal(selfApp.status, 403);

    // Admin approves
    const admApp = await reqJson(ctx.baseUrl, `/api/proposals/${propId}/approve`, {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { notes: 'Approved for Q4 logo' }
    });
    assert.equal(admApp.status, 200);
    assert.equal(admApp.json.proposal.status, 'approved');

    // Now rep can send cleanly!
    const sent = await reqJson(ctx.baseUrl, `/api/proposals/${propId}/send`, {
      method: 'POST',
      headers: { 'X-API-Key': REP_KEY },
      body: { ttlDays: 14 }
    });
    assert.equal(sent.status, 200);
    assert.equal(sent.json.proposal.status, 'sent');
    assert.ok(sent.json.dealRoomToken);
  } finally {
    await ctx.cleanup();
  }
});

test('09. Deal Desk approval rejection returns proposal to draft', async () => {
  const ctx = await startTempServer();
  try {
    const list = await reqJson(ctx.baseUrl, '/api/proposals?status=pending_approval', {
      headers: { 'X-API-Key': ADMIN_KEY }
    });
    assert.ok(list.json.proposals.length >= 1);
    const propId = list.json.proposals[0].id;

    const rej = await reqJson(ctx.baseUrl, `/api/proposals/${propId}/reject-approval`, {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { notes: 'Margin floor violated — trim discount to 10%' }
    });
    assert.equal(rej.status, 200);
    assert.equal(rej.json.proposal.status, 'draft');
    assert.equal(rej.json.proposal.approval.status, 'rejected');
  } finally {
    await ctx.cleanup();
  }
});

test('10. Zero-Leakage Buyer Deal Room strips internal costs, margins, notes, pinHash & internal comments', async () => {
  const ctx = await startTempServer();
  try {
    const list = await reqJson(ctx.baseUrl, '/api/proposals?status=viewed', {
      headers: { 'X-API-Key': ADMIN_KEY }
    });
    const hot = list.json.proposals[0];
    assert.ok(hot.dealRoomToken);
    assert.equal(hot.pinProtected, true);

    // Without PIN -> pinRequired: true, no pricing or comments exposed
    const locked = await reqJson(ctx.baseUrl, `/api/portal/proposal?token=${encodeURIComponent(hot.dealRoomToken)}`);
    assert.equal(locked.status, 200);
    assert.equal(locked.json.pinRequired, true);
    assert.equal(locked.json.proposal, undefined);

    // Wrong PIN -> 403
    const badPin = await reqJson(ctx.baseUrl, '/api/portal/unlock', {
      method: 'POST',
      body: { token: hot.dealRoomToken, pin: '9999' }
    });
    assert.equal(badPin.status, 403);
    assert.equal(badPin.json.code, 'INVALID_PIN');

    // Correct PIN (2026) -> returns unlockToken & zero-leakage buyer proposal
    const unlocked = await reqJson(ctx.baseUrl, '/api/portal/unlock', {
      method: 'POST',
      body: { token: hot.dealRoomToken, pin: '2026' }
    });
    assert.equal(unlocked.status, 200);
    assert.ok(unlocked.json.unlockToken);
    const rawStr = JSON.stringify(unlocked.json.proposal);

    assert.equal(rawStr.includes('unitCostCents'), false);
    assert.equal(rawStr.includes('totalCostCents'), false);
    assert.equal(rawStr.includes('grossProfitCents'), false);
    assert.equal(rawStr.includes('marginBps'), false);
    assert.equal(rawStr.includes('pinHash'), false);
    assert.equal(rawStr.includes('internalNotes'), false);
    assert.equal(rawStr.includes('Internal note: SE capacity'), false);
    assert.ok(unlocked.json.proposal.comments.every((c) => c.visibility === 'external'));
  } finally {
    await ctx.cleanup();
  }
});

test('11. Buyer interactive tier switching, optional add-on toggling & bounded qty steppers + anti-tampering', async () => {
  const ctx = await startTempServer();
  try {
    const list = await reqJson(ctx.baseUrl, '/api/proposals?status=viewed', { headers: { 'X-API-Key': ADMIN_KEY } });
    const hot = list.json.proposals[0];
    const unlock = await reqJson(ctx.baseUrl, '/api/portal/unlock', {
      method: 'POST',
      body: { token: hot.dealRoomToken, pin: '2026' }
    });
    const headers = { 'X-Deal-Token': hot.dealRoomToken, 'X-Deal-Unlock': unlock.json.unlockToken };

    // Switch to Growth option
    const sw = await reqJson(ctx.baseUrl, '/api/portal/selection', {
      method: 'POST',
      headers,
      body: { selectedOptionId: 'opt_growth' }
    });
    assert.equal(sw.status, 200);
    assert.equal(sw.json.proposal.pricing.selectedOptionId, 'opt_growth');
    const growthItems = sw.json.proposal.pricing.active.items;
    const seatItem = growthItems.find((i) => i.sku === 'PLAT-CORE');
    const ssoAddon = growthItems.find((i) => i.sku === 'SEC-SSO');

    // Attempt to tamper with price & toggle optional add-on + increase qty to 50 (triggers 18% volume tier!)
    const prevTotal = sw.json.proposal.pricing.active.grandTotalTcvCents;
    const upd = await reqJson(ctx.baseUrl, '/api/portal/selection', {
      method: 'POST',
      headers,
      body: {
        items: [
          { id: seatItem.id, qty: 50, unitPriceCents: 1 }, // price tamper MUST be ignored!
          { id: ssoAddon.id, selected: true }
        ]
      }
    });
    assert.equal(upd.status, 200);
    const updatedSeat = upd.json.proposal.pricing.active.items.find((i) => i.id === seatItem.id);
    assert.equal(updatedSeat.unitPriceCents, 4900); // untouched!
    assert.equal(updatedSeat.qty, 50);
    assert.equal(updatedSeat.volumeDiscountBps, 1800);
    assert.ok(upd.json.proposal.pricing.active.grandTotalTcvCents > prevTotal);

    // Attempt to deselect required seat item -> 400 ITEM_REQUIRED
    const badReq = await reqJson(ctx.baseUrl, '/api/portal/selection', {
      method: 'POST',
      headers,
      body: { items: [{ id: seatItem.id, selected: false }] }
    });
    assert.equal(badReq.status, 400);
    assert.equal(badReq.json.code, 'ITEM_REQUIRED');

    // Attempt qty outside maxQty -> 400 QTY_OUT_OF_RANGE
    const badQty = await reqJson(ctx.baseUrl, '/api/portal/selection', {
      method: 'POST',
      headers,
      body: { items: [{ id: seatItem.id, qty: 99999 }] }
    });
    assert.equal(badQty.status, 400);
    assert.equal(badQty.json.code, 'QTY_OUT_OF_RANGE');

    // Attempt to change qty on locked SSO add-on -> 400 QTY_LOCKED
    const lockedQty = await reqJson(ctx.baseUrl, '/api/portal/selection', {
      method: 'POST',
      headers,
      body: { items: [{ id: ssoAddon.id, qty: 3 }] }
    });
    assert.equal(lockedQty.status, 400);
    assert.equal(lockedQty.json.code, 'QTY_LOCKED');
  } finally {
    await ctx.cleanup();
  }
});

test('12. 1-Click Deal Acceptance mints Ed25519 PFAC1 Certificate verifiable offline via JWKS & detects tampering', async () => {
  const ctx = await startTempServer();
  try {
    const list = await reqJson(ctx.baseUrl, '/api/proposals?status=viewed', { headers: { 'X-API-Key': ADMIN_KEY } });
    const hot = list.json.proposals[0];
    const unlock = await reqJson(ctx.baseUrl, '/api/portal/unlock', {
      method: 'POST',
      body: { token: hot.dealRoomToken, pin: '2026' }
    });
    const headers = { 'X-Deal-Token': hot.dealRoomToken, 'X-Deal-Unlock': unlock.json.unlockToken };

    const acc = await reqJson(ctx.baseUrl, '/api/portal/accept', {
      method: 'POST',
      headers,
      body: {
        signerName: 'Sophia Patel',
        signerEmail: 'sophia.patel@vanguardfin.example',
        signerTitle: 'CTO',
        poNumber: 'PO-VF-9910',
        agreedToTerms: true
      }
    });
    assert.equal(acc.status, 200);
    assert.equal(acc.json.accepted, true);
    assert.equal(acc.json.proposal.status, 'accepted');
    const certToken = acc.json.certificate.certificate;
    assert.ok(certToken.split('.').length === 3);

    // Fetch JWKS and verify completely offline using SDK
    const jwks = await reqJson(ctx.baseUrl, '/.well-known/proposalforge-keys.json');
    const offline = verifyAcceptanceCertificateOffline(certToken, jwks.json);
    assert.equal(offline.valid, true);
    assert.equal(offline.claims.signerName, 'Sophia Patel');
    assert.equal(offline.claims.poNumber, 'PO-VF-9910');

    // Server-side verify endpoint also confirms valid
    const srvVerify = await reqJson(ctx.baseUrl, '/api/certificates/verify', {
      method: 'POST',
      body: { certificate: certToken }
    });
    assert.equal(srvVerify.status, 200);
    assert.equal(srvVerify.json.valid, true);

    // Tamper payload claim -> MUST fail offline & server verification
    const parts = certToken.split('.');
    const tamperedClaims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    tamperedClaims.grandTotalTcvCents = 1;
    const tamperedToken = `${parts[0]}.${Buffer.from(JSON.stringify(tamperedClaims)).toString('base64url')}.${parts[2]}`;
    assert.equal(verifyAcceptanceCertificateOffline(tamperedToken, jwks.json).valid, false);

    // Duplicate acceptance attempt -> 409 PROPOSAL_NOT_ACCEPTABLE
    const dupAcc = await reqJson(ctx.baseUrl, '/api/portal/accept', {
      method: 'POST',
      headers,
      body: { signerName: 'Again', signerEmail: 'again@example.com', agreedToTerms: true }
    });
    assert.equal(dupAcc.status, 409);
  } finally {
    await ctx.cleanup();
  }
});

test('13. Zero-downtime Ed25519 signing key rotation preserves verification of previously sealed certificates', async () => {
  const ctx = await startTempServer();
  try {
    const list = await reqJson(ctx.baseUrl, '/api/proposals?status=accepted', { headers: { 'X-API-Key': ADMIN_KEY } });
    const oldCert = list.json.proposals[0].acceptance.certificate.certificate;

    const rot = await reqJson(ctx.baseUrl, '/api/keys/rotate-signing', {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY }
    });
    assert.equal(rot.status, 201);
    assert.equal(rot.json.totalKeys, 2);

    const jwks = await reqJson(ctx.baseUrl, '/.well-known/proposalforge-keys.json');
    assert.equal(jwks.json.keys.length, 2);
    assert.equal(verifyAcceptanceCertificateOffline(oldCert, jwks.json).valid, true);
  } finally {
    await ctx.cleanup();
  }
});

test('14. Proposal Decline workflow & Buyer Q&A external comments', async () => {
  const ctx = await startTempServer();
  try {
    const list = await reqJson(ctx.baseUrl, '/api/proposals?status=draft', { headers: { 'X-API-Key': ADMIN_KEY } });
    const draft = list.json.proposals[0];
    const sent = await reqJson(ctx.baseUrl, `/api/proposals/${draft.id}/send`, {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {}
    });
    const headers = { 'X-Deal-Token': sent.json.dealRoomToken };

    const cmt = await reqJson(ctx.baseUrl, '/api/portal/comments', {
      method: 'POST',
      headers,
      body: { authorName: 'Dr. Hannah Brooks', body: 'Can we defer kickoff to Q2?' }
    });
    assert.equal(cmt.status, 201);

    const dec = await reqJson(ctx.baseUrl, '/api/portal/decline', {
      method: 'POST',
      headers,
      body: { declinedBy: 'Dr. Hannah Brooks', reason: 'Budget deferred to Q2' }
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.proposal.status, 'declined');
    assert.equal(dec.json.proposal.decline.reason, 'Budget deferred to Q2');
  } finally {
    await ctx.cleanup();
  }
});

test('15. Link Revocation immediately blocks Deal Room access with 410 Gone', async () => {
  const ctx = await startTempServer();
  try {
    const list = await reqJson(ctx.baseUrl, '/api/proposals?status=draft', { headers: { 'X-API-Key': ADMIN_KEY } });
    const draft = list.json.proposals[0];
    const sent = await reqJson(ctx.baseUrl, `/api/proposals/${draft.id}/send`, {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {}
    });
    const token = sent.json.dealRoomToken;

    const rev = await reqJson(ctx.baseUrl, `/api/proposals/${draft.id}/revoke`, {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { reason: 'Pricing revised' }
    });
    assert.equal(rev.status, 200);

    const probe = await reqJson(ctx.baseUrl, `/api/portal/proposal?token=${encodeURIComponent(token)}`);
    assert.equal(probe.status, 410);
    assert.equal(probe.json.code, 'TOKEN_REVOKED');
  } finally {
    await ctx.cleanup();
  }
});

test('16. Proposal expiration guard & automated expiry sweep', async () => {
  const ctx = await startTempServer();
  try {
    const created = await reqJson(ctx.baseUrl, '/api/proposals', {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {
        title: 'Expiring Promo Quote',
        clientCompany: 'Chronos Ltd',
        clientName: 'Ben',
        clientEmail: 'ben@chronos.example',
        validUntil: new Date(Date.now() - 60000).toISOString(),
        pricingOptions: [
          { id: 'o1', name: 'Promo', items: [{ name: 'License', billingCycle: 'annual', unitPriceCents: 100000, unitCostCents: 10000, qty: 1 }] }
        ]
      }
    });
    const sent = await reqJson(ctx.baseUrl, `/api/proposals/${created.json.proposal.id}/send`, {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {}
    });

    // Attempting to accept past validUntil -> 410 PROPOSAL_EXPIRED
    const acc = await reqJson(ctx.baseUrl, '/api/portal/accept', {
      method: 'POST',
      headers: { 'X-Deal-Token': sent.json.dealRoomToken },
      body: { signerName: 'Ben', signerEmail: 'ben@chronos.example', agreedToTerms: true }
    });
    assert.equal(acc.status, 410);
    assert.equal(acc.json.code, 'PROPOSAL_EXPIRED');

    // Create another expired sent proposal and verify sweep-expiry catches it
    const c2 = await reqJson(ctx.baseUrl, '/api/proposals', {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {
        title: 'Sweep Target',
        clientCompany: 'Chronos 2',
        validUntil: new Date(Date.now() - 3600000).toISOString(),
        pricingOptions: [
          { id: 'o1', name: 'Std', items: [{ name: 'License', billingCycle: 'annual', unitPriceCents: 100000, unitCostCents: 10000, qty: 1 }] }
        ]
      }
    });
    await reqJson(ctx.baseUrl, `/api/proposals/${c2.json.proposal.id}/send`, {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {}
    });
    const sweep = await reqJson(ctx.baseUrl, '/api/proposals/sweep-expiry', {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {}
    });
    assert.equal(sweep.status, 200);
    assert.ok(sweep.json.expiredIds.includes(c2.json.proposal.id));
  } finally {
    await ctx.cleanup();
  }
});

test('17. Buyer engagement telemetry accumulates section dwell times & computes Buying Intent Score', async () => {
  const ctx = await startTempServer();
  try {
    const list = await reqJson(ctx.baseUrl, '/api/proposals?status=draft', { headers: { 'X-API-Key': ADMIN_KEY } });
    const draft = list.json.proposals[0];
    const sent = await reqJson(ctx.baseUrl, `/api/proposals/${draft.id}/send`, {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {}
    });
    const headers = { 'X-Deal-Token': sent.json.dealRoomToken };

    // Two distinct stakeholders open & dwell on Pricing Table
    await reqJson(ctx.baseUrl, `/api/portal/proposal?token=${encodeURIComponent(sent.json.dealRoomToken)}&viewerEmail=buyer1@kestrel.example`);
    await reqJson(ctx.baseUrl, '/api/portal/telemetry', {
      method: 'POST',
      headers,
      body: { eventType: 'section_dwell', sectionId: 'pricing_table', sectionTitle: 'Commercial Pricing', durationMs: 90000, viewerEmail: 'buyer1@kestrel.example' }
    });
    await reqJson(ctx.baseUrl, '/api/portal/telemetry', {
      method: 'POST',
      headers,
      body: { eventType: 'section_dwell', sectionId: 'pricing_table', sectionTitle: 'Commercial Pricing', durationMs: 65000, viewerEmail: 'cfo@kestrel.example' }
    });
    await reqJson(ctx.baseUrl, '/api/portal/telemetry', {
      method: 'POST',
      headers,
      body: { eventType: 'download_pdf', sectionId: 'pricing_table', sectionTitle: 'Commercial Pricing', durationMs: 5000, viewerEmail: 'cfo@kestrel.example' }
    });

    const tel = await reqJson(ctx.baseUrl, `/api/proposals/${draft.id}/telemetry`, {
      headers: { 'X-API-Key': ADMIN_KEY }
    });
    assert.equal(tel.status, 200);
    assert.ok(tel.json.summary.uniqueStakeholders >= 2);
    assert.ok(tel.json.summary.pricingDwellMs >= 155000);
    assert.ok(tel.json.summary.intentScore >= 50);
    assert.ok(['hot', 'closing_now'].includes(tel.json.summary.temperature));
  } finally {
    await ctx.cleanup();
  }
});

test('18. Live SSRF-guarded HMAC-SHA256 webhooks, dual-secret rotation & SDK verifier middleware', async () => {
  const received = [];
  const sink = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({
        event: req.headers['x-proposalforge-event'],
        sig: req.headers['x-proposalforge-signature'],
        rawBody: Buffer.concat(chunks).toString('utf8')
      });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
    });
  });
  await new Promise((r) => sink.listen(0, '127.0.0.1', r));
  const sinkUrl = `http://127.0.0.1:${sink.address().port}/hook`;

  const ctx = await startTempServer();
  try {
    // Register webhook
    const wh = await reqJson(ctx.baseUrl, '/api/webhooks', {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { url: sinkUrl, events: ['*'] }
    });
    assert.equal(wh.status, 201);
    const oldSecret = wh.json.webhook.secret;

    // Rotate secret -> both old and new secrets must verify during grace window!
    const rot = await reqJson(ctx.baseUrl, `/api/webhooks/${wh.json.webhook.id}/rotate`, {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { graceHours: 24 }
    });
    assert.equal(rot.status, 200);
    const newSecret = rot.json.secret;

    // Trigger test ping
    const ping = await reqJson(ctx.baseUrl, `/api/webhooks/${wh.json.webhook.id}/test`, {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {}
    });
    assert.equal(ping.status, 200);
    assert.equal(ping.json.delivery.status, 'delivered');
    assert.equal(received.length, 1);

    // Verify with new secret AND with old secret (zero-downtime dual-secret check!)
    assert.equal(verifyWebhookSignature(received[0].rawBody, received[0].sig, newSecret).valid, true);
    assert.equal(verifyWebhookSignature(received[0].rawBody, received[0].sig, oldSecret).valid, true);
    assert.equal(verifyWebhookSignature(received[0].rawBody, received[0].sig, 'whsec_wrong').valid, false);

    // Middleware check
    let nextCalled = false;
    const mw = webhookVerifierMiddleware([newSecret]);
    mw({ headers: { 'x-proposalforge-signature': received[0].sig }, rawBody: received[0].rawBody }, {}, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);
  } finally {
    await ctx.cleanup();
    await new Promise((r) => sink.close(r));
  }
});

test('19. Scoped RBAC isolation across admin, sales_rep, observer & revoked keys', async () => {
  const ctx = await startTempServer();
  try {
    // Missing key -> 401
    const unauth = await reqJson(ctx.baseUrl, '/api/proposals');
    assert.equal(unauth.status, 401);

    // Observer can read analytics & audit but CANNOT create proposals or webhooks
    const obsRead = await reqJson(ctx.baseUrl, '/api/analytics', { headers: { 'X-API-Key': OBS_KEY } });
    assert.equal(obsRead.status, 200);
    const obsWrite = await reqJson(ctx.baseUrl, '/api/proposals', {
      method: 'POST',
      headers: { 'X-API-Key': OBS_KEY },
      body: { title: 'Blocked', clientCompany: 'X' }
    });
    assert.equal(obsWrite.status, 403);

    // Sales rep CANNOT update workspace guardrails or manage API keys
    const repWs = await reqJson(ctx.baseUrl, '/api/workspace', {
      method: 'PATCH',
      headers: { 'X-API-Key': REP_KEY },
      body: { marginFloorBps: 0 }
    });
    assert.equal(repWs.status, 403);

    // Mint & revoke a key -> revoked key must get 401
    const minted = await reqJson(ctx.baseUrl, '/api/keys', {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: { name: 'Temp Rep', role: 'sales_rep' }
    });
    const tempKey = minted.json.secretKey;
    const okBefore = await reqJson(ctx.baseUrl, '/api/proposals', { headers: { 'X-API-Key': tempKey } });
    assert.equal(okBefore.status, 200);

    await reqJson(ctx.baseUrl, `/api/keys/${minted.json.apiKey.id}`, {
      method: 'DELETE',
      headers: { 'X-API-Key': ADMIN_KEY }
    });
    const blockedAfter = await reqJson(ctx.baseUrl, '/api/proposals', { headers: { 'X-API-Key': tempKey } });
    assert.equal(blockedAfter.status, 401);
  } finally {
    await ctx.cleanup();
  }
});

test('20. Live SSE real-time stream broadcasts proposal events', async () => {
  const ctx = await startTempServer();
  try {
    const controller = new AbortController();
    const res = await fetch(`${ctx.baseUrl}/api/stream?apiKey=${encodeURIComponent(ADMIN_KEY)}`, {
      signal: controller.signal
    });
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type') || '', /text\/event-stream/);

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    const first = await reader.read();
    const chunk1 = decoder.decode(first.value);
    assert.match(chunk1, /event: connected/);

    // Trigger an event by sending draft proposal
    const list = await reqJson(ctx.baseUrl, '/api/proposals?status=draft', { headers: { 'X-API-Key': ADMIN_KEY } });
    await reqJson(ctx.baseUrl, `/api/proposals/${list.json.proposals[0].id}/send`, {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {}
    });

    const second = await reader.read();
    const chunk2 = decoder.decode(second.value);
    assert.match(chunk2, /event: proposal\.sent/);
    controller.abort();
  } finally {
    await ctx.cleanup();
  }
});

test('21. Raw UTF-8 BOM (0xEF 0xBB 0xBF) & Excel formula-injection neutralization across CSV exports', async () => {
  const ctx = await startTempServer();
  try {
    // Inject formula payload into a proposal title
    await reqJson(ctx.baseUrl, '/api/proposals', {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {
        title: '=cmd|\' /C calc\'!A0',
        clientCompany: '+HYPERLINK("http://evil.test")',
        pricingOptions: [
          { id: 'o1', name: 'Safe', items: [{ name: '@SUM(1,2)', billingCycle: 'one_time', unitPriceCents: 10000, unitCostCents: 1000, qty: 1 }] }
        ]
      }
    });

    for (const ep of ['/api/exports/proposals.csv', '/api/exports/catalog.csv', '/api/exports/telemetry.csv', '/api/exports/audit.csv']) {
      const res = await fetch(`${ctx.baseUrl}${ep}`, { headers: { 'X-API-Key': ADMIN_KEY } });
      assert.equal(res.status, 200);
      const buf = Buffer.from(await res.arrayBuffer());
      assert.equal(buf[0], 0xef);
      assert.equal(buf[1], 0xbb);
      assert.equal(buf[2], 0xbf);
      if (ep.includes('proposals')) {
        const text = buf.subarray(3).toString('utf8');
        assert.match(text, /"'=cmd/);
        assert.match(text, /"'\+HYPERLINK/);
      }
    }
    assert.equal(csvSafeCell('=1+1'), `"'=1+1"`);
  } finally {
    await ctx.cleanup();
  }
});

test('22. XSS-safe Printable A4 Proposal & Executed Acceptance Certificate HTML leaks zero internal costs', async () => {
  const ctx = await startTempServer();
  try {
    const created = await reqJson(ctx.baseUrl, '/api/proposals', {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {
        title: '<script>alert("xss")</script> Enterprise Deal',
        clientCompany: '<img src=x onerror=alert(1)> Corp',
        internalNotes: 'TOP_SECRET_MARGIN_77_PERCENT',
        pricingOptions: [
          { id: 'o1', name: 'Plan', items: [{ name: '<b>SKU</b>', billingCycle: 'annual', unitPriceCents: 500000, unitCostCents: 123456, qty: 1 }] }
        ]
      }
    });
    const htmlRes = await fetch(`${ctx.baseUrl}/api/proposals/${created.json.proposal.id}/print`, {
      headers: { 'X-API-Key': ADMIN_KEY }
    });
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.equal(html.includes('<script>alert'), false);
    assert.equal(html.includes('<img src=x'), false);
    assert.match(html, /&lt;script&gt;alert/);
    assert.equal(html.includes('TOP_SECRET_MARGIN_77_PERCENT'), false);
    assert.equal(html.includes('1,234.56'), false);
  } finally {
    await ctx.cleanup();
  }
});

test('23. Tamper-evident SHA-256 audit chain detects mutation and exports Forensic JSON bundle', async () => {
  const ctx = await startTempServer();
  try {
    const ok = await reqJson(ctx.baseUrl, '/api/audit/verify', { headers: { 'X-API-Key': ADMIN_KEY } });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.valid, true);
    assert.ok(ok.json.checked >= 1);

    const forensic = await reqJson(ctx.baseUrl, '/api/exports/forensic.json', { headers: { 'X-API-Key': ADMIN_KEY } });
    assert.equal(forensic.status, 200);
    assert.equal(forensic.json.auditVerification.valid, true);
    assert.ok(forensic.json.acceptedCertificates.length >= 1);

    // Mutate an entry in a cloned audit array and confirm tamper detection catches it
    const cloned = JSON.parse(JSON.stringify(ctx.app.store.state.auditLog));
    cloned[0].actor = 'tampered_attacker';
    const tamperedCheck = verifyAuditChain(cloned);
    assert.equal(tamperedCheck.valid, false);
    assert.equal(tamperedCheck.reason, 'ENTRY_HASH_TAMPERED');
  } finally {
    await ctx.cleanup();
  }
});

test('24. Atomic disk persistence survives full server restart with intact state & audit chain', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'proposalforge-persist-'));
  const dataPath = path.join(tmpDir, 'state.json');
  try {
    const app1 = createProposalForgeServer({ dataPath, allowLocalhostWebhooks: true });
    await new Promise((r) => app1.server.listen(0, '127.0.0.1', r));
    const url1 = `http://127.0.0.1:${app1.server.address().port}`;
    const created = await reqJson(url1, '/api/proposals', {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {
        title: 'Persistence Proof Deal',
        clientCompany: 'Granite Systems',
        pricingOptions: [{ id: 'o1', name: 'Base', items: [{ name: 'Core', billingCycle: 'annual', unitPriceCents: 120000, unitCostCents: 20000, qty: 1 }] }]
      }
    });
    assert.equal(created.status, 201);
    const createdId = created.json.proposal.id;
    await app1.close();

    // Restart from same dataPath
    const app2 = createProposalForgeServer({ dataPath, allowLocalhostWebhooks: true });
    await new Promise((r) => app2.server.listen(0, '127.0.0.1', r));
    const url2 = `http://127.0.0.1:${app2.server.address().port}`;
    const fetched = await reqJson(url2, `/api/proposals/${createdId}`, { headers: { 'X-API-Key': ADMIN_KEY } });
    assert.equal(fetched.status, 200);
    assert.equal(fetched.json.proposal.title, 'Persistence Proof Deal');
    const chain = await reqJson(url2, '/api/audit/verify', { headers: { 'X-API-Key': ADMIN_KEY } });
    assert.equal(chain.json.valid, true);
    await app2.close();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('25. Executive Sales Analytics computes pipeline TCV, won TCV, win rate, margin & hot deals', async () => {
  const ctx = await startTempServer();
  try {
    const res = await reqJson(ctx.baseUrl, '/api/analytics', { headers: { 'X-API-Key': ADMIN_KEY } });
    assert.equal(res.status, 200);
    const a = res.json.analytics;
    assert.ok(a.wonTcvCents > 0);
    assert.ok(a.openPipelineTcvCents > 0);
    assert.ok(a.avgGrossMarginPct > 50);
    assert.ok(a.hotDeals.length >= 1);
    assert.ok(a.repLeaderboard.length >= 2);
  } finally {
    await ctx.cleanup();
  }
});

test('26. 1-Line Shadow-DOM Embeddable Widget endpoint & zero-leakage public deal summary', async () => {
  const ctx = await startTempServer();
  try {
    const list = await reqJson(ctx.baseUrl, '/api/proposals?status=viewed', { headers: { 'X-API-Key': ADMIN_KEY } });
    const hot = list.json.proposals[0];

    const pub = await reqJson(ctx.baseUrl, `/api/public/widget/${encodeURIComponent(hot.slug)}`);
    assert.equal(pub.status, 200);
    assert.equal(pub.json.number, hot.number);
    assert.ok(pub.json.grandTotalTcvCents > 0);
    assert.equal(pub.json.unitCostCents, undefined);
    assert.equal(pub.json.marginBps, undefined);

    const wjs = await fetch(`${ctx.baseUrl}/widget/${encodeURIComponent(hot.slug)}.js`);
    assert.equal(wjs.status, 200);
    const code = await wjs.text();
    assert.match(code, /__PROPOSALFORGE_DEFAULT_SLUG__/);
    assert.match(code, /ProposalForgeWidget/);

    // Draft proposals MUST NOT be exposed via public widget
    const drafts = await reqJson(ctx.baseUrl, '/api/proposals?status=draft', { headers: { 'X-API-Key': ADMIN_KEY } });
    const draftPub = await reqJson(ctx.baseUrl, `/api/public/widget/${encodeURIComponent(drafts.json.proposals[0].slug)}`);
    assert.equal(draftPub.status, 404);

    // Express embed middleware helper
    const resMock = {};
    let called = false;
    proposalWidgetMiddleware('https://deals.example.com')({}, resMock, () => { called = true; });
    assert.equal(called, true);
    assert.match(resMock.locals.proposalForgeEmbed(hot.slug), /data-proposalforge-widget/);
  } finally {
    await ctx.cleanup();
  }
});

test('27. Official Zero-Dependency Node.js SDK end-to-end operations', async () => {
  const ctx = await startTempServer();
  try {
    const sdk = new ProposalForgeClient({ baseUrl: ctx.baseUrl, apiKey: ADMIN_KEY });
    const h = await sdk.health();
    assert.equal(h.service, 'proposalforge');

    const created = await sdk.createProposal({
      title: 'SDK Created Quote',
      clientCompany: 'Apex Robotics',
      clientName: 'Kai',
      clientEmail: 'kai@apex.example',
      pricingOptions: [{ id: 'o1', name: 'Pro', items: [{ name: 'API Plan', billingCycle: 'monthly', unitPriceCents: 25000, unitCostCents: 3000, qty: 1 }] }]
    });
    const sent = await sdk.sendProposal(created.proposal.id, { ttlDays: 7 });
    assert.ok(sent.portalPath.startsWith('/portal?token='));

    const audit = await sdk.verifyAuditChain();
    assert.equal(audit.valid, true);
  } finally {
    await ctx.cleanup();
  }
});

test('28. Official Async CLI (bin/proposalforge.js) executes health, proposals, verify-cert & verify-audit', async () => {
  const ctx = await startTempServer();
  try {
    const cliPath = path.join(__dirname, '..', 'bin', 'proposalforge.js');

    const { stdout: hOut } = await execFileAsync(process.execPath, [cliPath, 'health', '--url', ctx.baseUrl, '--key', ADMIN_KEY]);
    const hJson = JSON.parse(hOut);
    assert.equal(hJson.service, 'proposalforge');

    const { stdout: pOut } = await execFileAsync(process.execPath, [cliPath, 'proposals', '--status', 'accepted', '--url', ctx.baseUrl, '--key', ADMIN_KEY]);
    const pJson = JSON.parse(pOut);
    assert.ok(Array.isArray(pJson) && pJson.length >= 1);

    const list = await reqJson(ctx.baseUrl, '/api/proposals?status=accepted', { headers: { 'X-API-Key': ADMIN_KEY } });
    const cert = list.json.proposals[0].acceptance.certificate.certificate;

    const { stdout: cOut } = await execFileAsync(process.execPath, [cliPath, 'verify-cert', cert, '--url', ctx.baseUrl, '--key', ADMIN_KEY]);
    assert.equal(JSON.parse(cOut).valid, true);

    const { stdout: aOut } = await execFileAsync(process.execPath, [cliPath, 'verify-audit', '--url', ctx.baseUrl, '--key', ADMIN_KEY]);
    assert.equal(JSON.parse(aOut).valid, true);
  } finally {
    await ctx.cleanup();
  }
});

test('29. Proposal versioning & revision superseding active link resets approval when guardrails breached', async () => {
  const ctx = await startTempServer();
  try {
    const list = await reqJson(ctx.baseUrl, '/api/proposals?status=draft', { headers: { 'X-API-Key': ADMIN_KEY } });
    const draft = list.json.proposals[0];
    const sent = await reqJson(ctx.baseUrl, `/api/proposals/${draft.id}/send`, {
      method: 'POST',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {}
    });
    const oldToken = sent.json.dealRoomToken;

    // Revise proposal with supersedeActiveLink: true and heavy discount
    const patched = await reqJson(ctx.baseUrl, `/api/proposals/${draft.id}`, {
      method: 'PATCH',
      headers: { 'X-API-Key': ADMIN_KEY },
      body: {
        supersedeActiveLink: true,
        pricingOptions: [
          { id: 'o1', name: 'Revised Heavy Disc', discountBps: 4000, items: [{ name: 'Core', billingCycle: 'monthly', unitPriceCents: 100000, unitCostCents: 50000, qty: 1 }] }
        ]
      }
    });
    assert.equal(patched.status, 200);
    assert.equal(patched.json.proposal.version, draft.version + 1);
    assert.equal(patched.json.proposal.approval.status, 'required');

    // Old link is now superseded / revoked (410)
    const oldProbe = await reqJson(ctx.baseUrl, `/api/portal/proposal?token=${encodeURIComponent(oldToken)}`);
    assert.equal(oldProbe.status, 410);
  } finally {
    await ctx.cleanup();
  }
});

test('30. Static UI assets serve cleanly & 100% UI-to-API route parity audit', async () => {
  const ctx = await startTempServer();
  try {
    for (const [asset, expectedType] of [
      ['/', 'text/html'],
      ['/portal', 'text/html'],
      ['/styles.css', 'text/css'],
      ['/app.js', 'application/javascript'],
      ['/portal.js', 'application/javascript'],
      ['/widget.js', 'application/javascript']
    ]) {
      const r = await fetch(`${ctx.baseUrl}${asset}`);
      assert.equal(r.status, 200, `Asset ${asset} failed`);
      assert.match(r.headers.get('content-type') || '', new RegExp(expectedType));
    }

    // Audit every static /api/... endpoint referenced in public/app.js, public/portal.js, public/widget.js
    const pubDir = path.join(__dirname, '..', 'public');
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js', 'index.html'];
    const discoveredRoutes = new Set();
    const routeRe = /['"`](\/api\/[a-zA-Z0-9_./-]+)(?:\?[^'"`]*)?['"`]/g;

    for (const file of uiFiles) {
      const src = fs.readFileSync(path.join(pubDir, file), 'utf8');
      let m;
      while ((m = routeRe.exec(src)) !== null) {
        const ep = m[1];
        if (!ep.endsWith('/')) discoveredRoutes.add(ep);
      }
    }
    assert.ok(discoveredRoutes.size >= 15, 'Should discover UI API endpoints');
    for (const ep of discoveredRoutes) {
      assert.ok(
        serverSrc.includes(ep),
        `UI route ${ep} must exist in src/server.js`
      );
    }
  } finally {
    await ctx.cleanup();
  }
});
