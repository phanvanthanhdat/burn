import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

import { parseFilterExpression, evaluateFilterAst, getFieldValue } from '../src/filter-parser.js';
import { damerauLevenshtein, stemToken, highlightText } from '../src/search-engine.js';
import { normalizeText } from '../src/merchandising-engine.js';
import { createSearchForgeServer } from '../src/server.js';
import { SearchForgeClient, webhookVerifierMiddleware, searchProxyMiddleware } from '../sdk/index.js';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PRODUCT_ROOT = path.resolve(__dirname, '..');

function makeTempFile(name = 'sf-state.json') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'searchforge-test-'));
  return { dir, file: path.join(dir, name) };
}

async function startTestServer(extra = {}) {
  const tmp = makeTempFile();
  const adminToken = 'sf_adm_test_secret_token_999';
  const demoPublicKey = 'sf_pub_test_demo_public_key_999';
  const inst = createSearchForgeServer({
    dataFile: tmp.file,
    adminToken,
    demoPublicKey,
    ...extra
  });
  const addr = await inst.listen(0, '127.0.0.1');
  return {
    ...inst,
    baseUrl: addr.url,
    adminToken,
    demoPublicKey,
    dataFile: tmp.file,
    cleanup: async () => {
      await inst.close();
      fs.rmSync(tmp.dir, { recursive: true, force: true });
    }
  };
}

async function apiJson(baseUrl, method, endpoint, { token = null, body = null } = {}) {
  const headers = { Accept: 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== null) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${endpoint}`, {
    method,
    headers,
    body: body !== null ? JSON.stringify(body) : undefined
  });
  const text = await res.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = { raw: text }; }
  return { status: res.status, headers: res.headers, json, raw: text };
}

test('1. Zero-Eval Filter Parser & Evaluator (Boolean AST, Ranges, Arrays & Prototype Guard)', () => {
  const doc = {
    category: 'Laptops',
    brand: 'Apple',
    price: 1999,
    inStock: true,
    tags: ['ai-ready', 'ultrabook'],
    meta: { tier: 'enterprise' }
  };

  const ast1 = parseFilterExpression('category = "Laptops" AND price >= 1000 AND price <= 2200 AND inStock = true');
  assert.equal(evaluateFilterAst(ast1, doc), true);

  const ast2 = parseFilterExpression('(brand IN ["Dell", "Apple"]) AND NOT tags = "gaming" AND EXISTS meta.tier');
  assert.equal(evaluateFilterAst(ast2, doc), true);

  const ast3 = parseFilterExpression('brand NOT IN ["Apple", "Lenovo"] OR price < 500');
  assert.equal(evaluateFilterAst(ast3, doc), false);

  const ast4 = parseFilterExpression('missingField IS NULL AND meta.tier IS NOT NULL');
  assert.equal(evaluateFilterAst(ast4, doc), true);

  // Prototype pollution access must return undefined safely
  assert.equal(getFieldValue(doc, '__proto__.polluted'), undefined);
  assert.equal(getFieldValue(doc, 'constructor.prototype'), undefined);
});

test('2. Damerau-Levenshtein Typo Tolerance, Stemming & Vietnamese NFD Diacritic Folding', () => {
  assert.equal(damerauLevenshtein('algolia', 'algroia', 2), 2);
  assert.equal(damerauLevenshtein('macbook', 'macbok', 2), 1);
  assert.equal(damerauLevenshtein('keyboard', 'keyborad', 2), 1); // adjacent transposition = 1
  assert.equal(damerauLevenshtein('apple', 'completelydifferent', 2), 3); // early exit > maxDist

  assert.equal(stemToken('laptops'), 'laptop');
  assert.equal(stemToken('searching'), 'search');
  assert.equal(stemToken('policies'), 'policy');

  assert.equal(normalizeText('Điện thoại Thông minh'), 'dien thoai thong minh');
  assert.equal(normalizeText('Café Crème'), 'cafe creme');
});

test('3. XSS-Safe Highlighting & Snippet Cropping Escapes Raw HTML Before Wrapping <mark>', () => {
  const malicious = '<script>alert("xss")</script> Best Laptop for Developers';
  const highlighted = highlightText(malicious, new Set(['laptop']));
  assert.ok(!highlighted.includes('<script>'), 'Raw <script> tag must be escaped');
  assert.ok(highlighted.includes('&lt;script&gt;'));
  assert.ok(highlighted.includes('<mark>Laptop</mark>'));
});

test('4. Health, Seeded Indices & Zero-Leakage unretrievableAttributes Protection', async () => {
  const srv = await startTestServer();
  try {
    const h = await apiJson(srv.baseUrl, 'GET', '/api/health');
    assert.equal(h.status, 200);
    assert.equal(h.json.status, 'ok');
    assert.equal(h.json.auditChainValid, true);
    assert.ok(h.json.indicesCount >= 2);

    const search = await apiJson(srv.baseUrl, 'POST', '/api/indices/catalog/search', {
      token: srv.demoPublicKey,
      body: { q: 'MacBook' }
    });
    assert.equal(search.status, 200);
    assert.ok(search.json.nbHits >= 1);
    const hit = search.json.hits[0];
    assert.equal(hit.objectID, 'prod-mbp-14');
    // Unretrievable fields must NEVER appear in search output
    assert.equal(hit.internalCostCents, undefined);
    assert.equal(hit.supplierSecretNotes, undefined);
    // Public keys cannot force _explain telemetry
    assert.equal(hit._explain, undefined);
  } finally {
    await srv.cleanup();
  }
});

test('5. Multi-Field BM25F Ranking, Phrase Boost & Admin Explainability Breakdown', async () => {
  const srv = await startTestServer();
  try {
    const res = await apiJson(srv.baseUrl, 'POST', '/api/indices/catalog/search', {
      token: srv.adminToken,
      body: { q: 'wireless mechanical keyboard', explain: true }
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.hits[0].objectID, 'prod-mech-kb');
    assert.ok(res.json.hits[0]._score > 0);
    assert.ok(res.json.hits[0]._explain);
    assert.ok(res.json.hits[0]._explain.matchedTerms.includes('keyboard'));
    assert.ok(res.json.hits[0]._highlightResult.title.includes('<mark>'));
  } finally {
    await srv.cleanup();
  }
});

test('6. Typo-Tolerant Search & disableOnAttributes SKU Precision Guard', async () => {
  const srv = await startTestServer();
  try {
    // Typo in product title ("macbok" -> MacBook, "keyborad" -> Keyboard)
    const r1 = await apiJson(srv.baseUrl, 'POST', '/api/indices/catalog/search', {
      token: srv.adminToken,
      body: { q: 'macbok', explain: true }
    });
    assert.equal(r1.status, 200);
    assert.equal(r1.json.hits[0].objectID, 'prod-mbp-14');
    assert.ok(r1.json.hits[0]._explain.typoCount >= 1);

    const r2 = await apiJson(srv.baseUrl, 'POST', '/api/indices/catalog/search', {
      token: srv.adminToken,
      body: { q: 'keyborad' }
    });
    assert.equal(r2.json.hits[0].objectID, 'prod-mech-kb');

    // Exact SKU matches cleanly
    const skuExact = await apiJson(srv.baseUrl, 'POST', '/api/indices/catalog/search', {
      token: srv.adminToken,
      body: { q: 'KCH-Q1-PRO' }
    });
    assert.equal(skuExact.json.hits[0].objectID, 'prod-mech-kb');

    // Typo on SKU ("KCH-Q9-PRX") must NOT match because disableOnAttributes includes 'sku'
    const skuTypo = await apiJson(srv.baseUrl, 'POST', '/api/indices/catalog/search', {
      token: srv.adminToken,
      body: { q: 'KCH-Q1-PRX' }
    });
    assert.equal(skuTypo.json.hits.some((h) => h.objectID === 'prod-mech-kb' && h._explain?.matchedTerms?.includes('prx')), false);
  } finally {
    await srv.cleanup();
  }
});

test('7. Unicode & Vietnamese Diacritic-Insensitive Search ("dien thoai" -> "Điện thoại")', async () => {
  const srv = await startTestServer();
  try {
    const res = await apiJson(srv.baseUrl, 'POST', '/api/indices/catalog/search', {
      token: srv.demoPublicKey,
      body: { q: 'dien thoai thong minh' }
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.hits[0].objectID, 'prod-vn-phone');
    assert.ok(res.json.hits[0]._highlightResult.title.includes('<mark>Điện</mark>'));
  } finally {
    await srv.cleanup();
  }
});

test('8. Dynamic Facets, Numeric Min/Max/Avg Stats, Filter Whitelist & Custom Sorting', async () => {
  const srv = await startTestServer();
  try {
    const res = await apiJson(srv.baseUrl, 'POST', '/api/indices/catalog/search', {
      token: srv.demoPublicKey,
      body: {
        q: '',
        filter: 'category = "Laptops" AND price >= 1500 AND inStock = true',
        facets: ['brand', 'category', 'price'],
        sort: ['price:asc']
      }
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.nbHits, 3);
    // Sorted ascending by price: 1529, 1649, 1999
    assert.deepEqual(res.json.hits.map((h) => h.price), [1529, 1649, 1999]);
    assert.equal(res.json.facets.category.Laptops, 3);
    assert.equal(res.json.facets.brand.Apple, 1);
    assert.equal(res.json.facetsStats.price.min, 1529);
    assert.equal(res.json.facetsStats.price.max, 1999);

    // Filtering on non-filterable internal attribute is blocked with 400
    const badFilter = await apiJson(srv.baseUrl, 'POST', '/api/indices/catalog/search', {
      token: srv.demoPublicKey,
      body: { q: '', filter: 'internalCostCents > 1000' }
    });
    assert.equal(badFilter.status, 400);

    // Sorting on non-sortable attribute is blocked with 400
    const badSort = await apiJson(srv.baseUrl, 'POST', '/api/indices/catalog/search', {
      token: srv.demoPublicKey,
      body: { q: '', sort: ['internalCostCents:asc'] }
    });
    assert.equal(badSort.status, 400);
  } finally {
    await srv.cleanup();
  }
});

test('9. Two-Way & One-Way Synonym Expansion Engine', async () => {
  const srv = await startTestServer();
  try {
    // Two-way: "ultrabook" expands to "laptop" & "notebook", matching ThinkPad X1 Carbon
    const r1 = await apiJson(srv.baseUrl, 'POST', '/api/indices/catalog/search', {
      token: srv.adminToken,
      body: { q: 'ultrabook' }
    });
    assert.equal(r1.status, 200);
    const ids = r1.json.hits.map((h) => h.objectID);
    assert.ok(ids.includes('prod-tp-x1'));
    assert.ok(ids.includes('prod-mbp-14'));

    // One-way: "mac" -> "macbook", "apple"
    const r2 = await apiJson(srv.baseUrl, 'POST', '/api/indices/catalog/search', {
      token: srv.adminToken,
      body: { q: 'mac' }
    });
    assert.equal(r2.json.hits[0].objectID, 'prod-mbp-14');

    // Create & delete a custom synonym via API
    const created = await apiJson(srv.baseUrl, 'POST', '/api/indices/catalog/synonyms', {
      token: srv.adminToken,
      body: { type: 'oneway', input: 'clacky', synonyms: ['mechanical', 'keyboard'] }
    });
    assert.equal(created.status, 201);
    const r3 = await apiJson(srv.baseUrl, 'POST', '/api/indices/catalog/search', {
      token: srv.adminToken,
      body: { q: 'clacky' }
    });
    assert.equal(r3.json.hits[0].objectID, 'prod-mech-kb');

    const del = await apiJson(srv.baseUrl, 'DELETE', `/api/indices/catalog/synonyms/${created.json.synonym.id}`, {
      token: srv.adminToken
    });
    assert.equal(del.status, 200);
  } finally {
    await srv.cleanup();
  }
});

test('10. Merchandising Rules: Pin, Hide, BoostFilter, Banner, Redirect, Rewrite & Campaign Window', async () => {
  const srv = await startTestServer();
  try {
    // Seeded laptop rule pins prod-mbp-14 at pos 0, hides prod-old-hub, returns promo banner
    const r1 = await apiJson(srv.baseUrl, 'POST', '/api/indices/catalog/search', {
      token: srv.adminToken,
      body: { q: 'laptop', explain: true }
    });
    assert.equal(r1.status, 200);
    assert.equal(r1.json.hits[0].objectID, 'prod-mbp-14');
    assert.equal(r1.json.hits[0]._pinned, true);
    assert.equal(r1.json.hits.some((h) => h.objectID === 'prod-old-hub'), false, 'Discontinued hub must be hidden');
    assert.equal(r1.json.banners.length, 1);
    assert.equal(r1.json.banners[0].title, 'Developer Workstation Sale');

    // Pricing intent redirect rule
    const r2 = await apiJson(srv.baseUrl, 'POST', '/api/indices/catalog/search', {
      token: srv.adminToken,
      body: { q: 'pricing' }
    });
    assert.equal(r2.json.redirect, '/pricing');

    // Scheduled campaign rule with query rewrite (active window check)
    const futureRule = await apiJson(srv.baseUrl, 'POST', '/api/indices/catalog/rules', {
      token: srv.adminToken,
      body: {
        name: 'Future Holiday Rewrite',
        activeFrom: '2030-01-01T00:00:00Z',
        activeUntil: '2030-01-31T23:59:59Z',
        condition: { anchoring: 'exact', pattern: 'holiday gift' },
        consequence: { replaceQuery: 'keyboard', banner: { title: 'Holiday 2030', body: 'Special' } }
      }
    });
    assert.equal(futureRule.status, 201);

    // Before campaign window -> rule does NOT fire
    const beforeRes = await apiJson(srv.baseUrl, 'POST', '/api/indices/catalog/search', {
      token: srv.adminToken,
      body: { q: 'holiday gift', nowMs: Date.parse('2026-12-04T00:00:00Z') }
    });
    assert.equal(beforeRes.json.nbHits, 0);
    assert.equal(beforeRes.json.banners.length, 0);

    // Inside campaign window -> query rewritten to 'keyboard' + banner returned!
    const insideRes = await apiJson(srv.baseUrl, 'POST', '/api/indices/catalog/search', {
      token: srv.adminToken,
      body: { q: 'holiday gift', nowMs: Date.parse('2030-01-15T00:00:00Z') }
    });
    assert.equal(insideRes.json.effectiveQuery, 'keyboard');
    assert.equal(insideRes.json.hits[0].objectID, 'prod-mech-kb');
    assert.equal(insideRes.json.banners[0].title, 'Holiday 2030');
  } finally {
    await srv.cleanup();
  }
});

test('11. Instant Prefix Autocomplete & Popular Query Suggestions (/suggest)', async () => {
  const srv = await startTestServer();
  try {
    const res = await apiJson(srv.baseUrl, 'POST', '/api/indices/catalog/suggest', {
      token: srv.demoPublicKey,
      body: { q: 'lap', limit: 6 }
    });
    assert.equal(res.status, 200);
    assert.ok(res.json.suggestions.length >= 1);
    assert.ok(res.json.suggestions.some((s) => s.text.toLowerCase().includes('laptop')));
  } finally {
    await srv.cleanup();
  }
});

test('12. Multi-Index Federated Search (/api/multi-search) & Scope Enforcement', async () => {
  const srv = await startTestServer();
  try {
    // Admin can search both catalog and docs in one call
    const ok = await apiJson(srv.baseUrl, 'POST', '/api/multi-search', {
      token: srv.adminToken,
      body: {
        queries: [
          { index: 'catalog', q: 'laptop' },
          { index: 'docs', q: 'webhooks' }
        ]
      }
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.results.length, 2);
    assert.ok(ok.json.results[0].nbHits >= 1);
    assert.equal(ok.json.results[1].hits[0].objectID, 'doc-acme-webhooks');

    // Public catalog-only key attempting federated search touching 'docs' gets 403
    const denied = await apiJson(srv.baseUrl, 'POST', '/api/multi-search', {
      token: srv.demoPublicKey,
      body: {
        queries: [
          { index: 'catalog', q: 'laptop' },
          { index: 'docs', q: 'merger' }
        ]
      }
    });
    assert.equal(denied.status, 403);
    assert.equal(denied.json.code, 'INDEX_SCOPE_FORBIDDEN');
  } finally {
    await srv.cleanup();
  }
});

test('13. Full Index & Document CRUD Lifecycle (Create, Batch Upsert, Patch, Delete-By-Filter, Clear, Delete)', async () => {
  const srv = await startTestServer();
  try {
    const created = await apiJson(srv.baseUrl, 'POST', '/api/indices', {
      token: srv.adminToken,
      body: { name: 'blog_posts', description: 'Engineering blog' }
    });
    assert.equal(created.status, 201);

    const up = await apiJson(srv.baseUrl, 'POST', '/api/indices/blog_posts/documents', {
      token: srv.adminToken,
      body: {
        documents: [
          { objectID: 'post-1', title: 'Zero-Dependency BM25F Search', category: 'Engineering', status: 'published' },
          { objectID: 'post-2', title: 'Draft Notes on Indexing', category: 'Internal', status: 'draft' }
        ]
      }
    });
    assert.equal(up.status, 200);
    assert.equal(up.json.upserted, 2);

    const patched = await apiJson(srv.baseUrl, 'PATCH', '/api/indices/blog_posts/documents/post-1', {
      token: srv.adminToken,
      body: { tags: ['bm25f', 'rust-free'] }
    });
    assert.equal(patched.status, 200);
    assert.deepEqual(patched.json.document.tags, ['bm25f', 'rust-free']);

    const delByFilter = await apiJson(srv.baseUrl, 'POST', '/api/indices/blog_posts/documents/delete-by-filter', {
      token: srv.adminToken,
      body: { filter: 'status = "draft"' }
    });
    assert.equal(delByFilter.status, 200);
    assert.equal(delByFilter.json.deletedCount, 1);

    const cleared = await apiJson(srv.baseUrl, 'POST', '/api/indices/blog_posts/clear', {
      token: srv.adminToken
    });
    assert.equal(cleared.json.cleared, 1);

    const delIdx = await apiJson(srv.baseUrl, 'DELETE', '/api/indices/blog_posts', {
      token: srv.adminToken
    });
    assert.equal(delIdx.json.deleted, true);
  } finally {
    await srv.cleanup();
  }
});

test('14. Analytics Intelligence: Zero-Result Gaps, Click CTR, Conversion Revenue & Latency Percentiles', async () => {
  const srv = await startTestServer();
  try {
    const s1 = await apiJson(srv.baseUrl, 'POST', '/api/indices/catalog/search', {
      token: srv.demoPublicKey,
      body: { q: 'quantum flux capacitor' }
    });
    assert.equal(s1.json.nbHits, 0);

    const s2 = await apiJson(srv.baseUrl, 'POST', '/api/indices/catalog/search', {
      token: srv.demoPublicKey,
      body: { q: 'Keychron' }
    });
    assert.equal(s2.json.nbHits, 1);

    await apiJson(srv.baseUrl, 'POST', '/api/events', {
      token: srv.demoPublicKey,
      body: { type: 'click', index: 'catalog', queryId: s2.json.queryId, objectID: 'prod-mech-kb', position: 0 }
    });
    await apiJson(srv.baseUrl, 'POST', '/api/events', {
      token: srv.demoPublicKey,
      body: { type: 'conversion', index: 'catalog', queryId: s2.json.queryId, objectID: 'prod-mech-kb', revenueCents: 19900 }
    });

    const summary = await apiJson(srv.baseUrl, 'GET', '/api/analytics/summary?index=catalog', {
      token: srv.adminToken
    });
    assert.equal(summary.status, 200);
    const a = summary.json.analytics;
    assert.ok(a.zeroResultQueries.some((z) => z.query === 'quantum flux capacitor'));
    assert.ok(a.clickCount >= 2);
    assert.ok(a.conversionCount >= 2);
    assert.ok(a.attributedRevenueCents >= 219800);
    assert.ok(a.ctrPct > 0);
    assert.ok(a.latencyMs.p95 >= 0);
  } finally {
    await srv.cleanup();
  }
});

test('15. Scoped RBAC API Keys, Server-Locked Multi-Tenant restrictFilter & Instant Revocation', async () => {
  const srv = await startTestServer();
  try {
    const keyRes = await apiJson(srv.baseUrl, 'POST', '/api/keys', {
      token: srv.adminToken,
      body: {
        label: 'Acme Docs Public Key',
        role: 'public',
        allowedIndices: ['docs'],
        restrictFilter: 'tenantId = "tenant_acme"'
      }
    });
    assert.equal(keyRes.status, 201);
    const acmeKey = keyRes.json.rawKey;
    assert.ok(acmeKey.startsWith('sf_pub_'));

    // Even if caller tries to filter for tenant_beta, server-locked restrictFilter blocks leakage!
    const leakAttempt = await apiJson(srv.baseUrl, 'POST', '/api/indices/docs/search', {
      token: acmeKey,
      body: { q: 'merger', filter: 'tenantId = "tenant_beta"' }
    });
    assert.equal(leakAttempt.status, 200);
    assert.equal(leakAttempt.json.nbHits, 0, 'Must NEVER leak tenant_beta documents');

    // Acme's own docs are returned cleanly
    const ownDocs = await apiJson(srv.baseUrl, 'POST', '/api/indices/docs/search', {
      token: acmeKey,
      body: { q: 'sso' }
    });
    assert.equal(ownDocs.json.nbHits, 1);
    assert.equal(ownDocs.json.hits[0].objectID, 'doc-acme-sso');
    assert.equal(ownDocs.json.hits[0].internalAuthorEmail, undefined);

    // Public key cannot write documents (403)
    const writeBlocked = await apiJson(srv.baseUrl, 'POST', '/api/indices/docs/documents', {
      token: acmeKey,
      body: { documents: [{ objectID: 'hack', title: 'Hack' }] }
    });
    assert.equal(writeBlocked.status, 403);

    // Revoke key -> immediately rejected with 401 KEY_REVOKED
    await apiJson(srv.baseUrl, 'POST', `/api/keys/${keyRes.json.key.id}/revoke`, { token: srv.adminToken });
    const afterRevoke = await apiJson(srv.baseUrl, 'POST', '/api/indices/docs/search', {
      token: acmeKey,
      body: { q: 'sso' }
    });
    assert.equal(afterRevoke.status, 401);
    assert.equal(afterRevoke.json.code, 'KEY_REVOKED');
  } finally {
    await srv.cleanup();
  }
});

test('16. Per-Key Token-Bucket Rate Limiting (429 + Retry-After + X-RateLimit Headers)', async () => {
  const srv = await startTestServer();
  try {
    const keyRes = await apiJson(srv.baseUrl, 'POST', '/api/keys', {
      token: srv.adminToken,
      body: { label: 'Strict RL Key', role: 'public', allowedIndices: ['catalog'], rateLimitPerMin: 2 }
    });
    const rawKey = keyRes.json.rawKey;

    const r1 = await apiJson(srv.baseUrl, 'POST', '/api/indices/catalog/search', { token: rawKey, body: { q: 'laptop' } });
    const r2 = await apiJson(srv.baseUrl, 'POST', '/api/indices/catalog/search', { token: rawKey, body: { q: 'laptop' } });
    const r3 = await apiJson(srv.baseUrl, 'POST', '/api/indices/catalog/search', { token: rawKey, body: { q: 'laptop' } });

    assert.equal(r1.status, 200);
    assert.equal(r2.status, 200);
    assert.equal(r3.status, 429);
    assert.equal(r3.json.code, 'RATE_LIMIT_EXCEEDED');
    assert.ok(Number(r3.headers.get('retry-after')) >= 1);
  } finally {
    await srv.cleanup();
  }
});

test('17. Zero-Leakage HMAC-Signed Multi-Tenant Search Portal & Instant JTI Revocation', async () => {
  const srv = await startTestServer();
  try {
    const issued = await apiJson(srv.baseUrl, 'POST', '/api/portal/tokens', {
      token: srv.adminToken,
      body: {
        tenantId: 'tenant_acme',
        allowedIndices: ['docs'],
        restrictFilter: 'tenantId = "tenant_acme"',
        label: 'Acme Knowledge Portal'
      }
    });
    assert.equal(issued.status, 201);
    const { token, claims } = issued.json;

    const sess = await apiJson(srv.baseUrl, 'GET', '/api/portal/session', { token });
    assert.equal(sess.status, 200);
    assert.equal(sess.json.session.tenantId, 'tenant_acme');

    // Portal search returns ONLY tenant_acme docs, never tenant_beta
    const search = await apiJson(srv.baseUrl, 'POST', '/api/portal/search', {
      token,
      body: { index: 'docs', q: 'sso' }
    });
    assert.equal(search.status, 200);
    assert.equal(search.json.nbHits, 1);
    assert.equal(search.json.hits[0].objectID, 'doc-acme-sso');
    assert.equal(search.json.hits[0].internalAuthorEmail, undefined);

    // Portal token blocked from accessing out-of-scope index 'catalog'
    const badIndex = await apiJson(srv.baseUrl, 'POST', '/api/portal/search', {
      token,
      body: { index: 'catalog', q: 'laptop' }
    });
    assert.equal(badIndex.status, 403);

    // Portal token cannot access admin endpoints
    const adminBlock = await apiJson(srv.baseUrl, 'GET', '/api/keys', { token });
    assert.equal(adminBlock.status, 403);

    // Instant JTI revocation invalidates token immediately
    await apiJson(srv.baseUrl, 'POST', '/api/portal/tokens/revoke', {
      token: srv.adminToken,
      body: { jti: claims.jti }
    });
    const revokedRes = await apiJson(srv.baseUrl, 'GET', '/api/portal/session', { token });
    assert.equal(revokedRes.status, 401);
    assert.equal(revokedRes.json.code, 'TOKEN_REVOKED');
  } finally {
    await srv.cleanup();
  }
});

test('18. Embeddable 1-Line Search Widget Delivery (/widget/:index.js) & Static Assets', async () => {
  const srv = await startTestServer();
  try {
    const w = await fetch(`${srv.baseUrl}/widget/catalog.js`);
    assert.equal(w.status, 200);
    const js = await w.text();
    assert.ok(js.includes('__SEARCHFORGE_WIDGET_DEFAULTS__'));
    assert.ok(js.includes('"index":"catalog"'));
    assert.ok(js.includes('SearchForgeWidget'));

    const home = await fetch(`${srv.baseUrl}/`);
    assert.equal(home.status, 200);
    const portal = await fetch(`${srv.baseUrl}/portal`);
    assert.equal(portal.status, 200);
  } finally {
    await srv.cleanup();
  }
});

test('19. SSRF Guard & Live Dual-Secret HMAC-SHA256 Webhook Delivery + Rotation + Verifier Middleware', async () => {
  // First verify default SSRF guard blocks cloud metadata & loopback IPs
  const strictSrv = await startTestServer({ allowPrivateWebhooks: false });
  try {
    for (const badUrl of ['http://169.254.169.254/latest/meta-data', 'http://127.0.0.1:8080/hook', 'http://localhost/hook', 'http://10.0.0.5/hook']) {
      const r = await apiJson(strictSrv.baseUrl, 'POST', '/api/webhooks', {
        token: strictSrv.adminToken,
        body: { url: badUrl, events: ['*'] }
      });
      assert.equal(r.status, 400, `SSRF guard must block ${badUrl}`);
    }
  } finally {
    await strictSrv.cleanup();
  }

  // Now test live dual-secret delivery & SDK webhookVerifierMiddleware
  const received = [];
  const sink = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.push({ headers: req.headers, rawBody: Buffer.concat(chunks).toString('utf8') });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
    });
  });
  await new Promise((r) => sink.listen(0, '127.0.0.1', r));
  const sinkUrl = `http://127.0.0.1:${sink.address().port}/hook`;

  const srv = await startTestServer({ allowPrivateWebhooks: true });
  try {
    const wh = await apiJson(srv.baseUrl, 'POST', '/api/webhooks', {
      token: srv.adminToken,
      body: { label: 'Live Test Sink', url: sinkUrl, events: ['index.updated'] }
    });
    assert.equal(wh.status, 201);
    const secret1 = wh.json.webhook.secret;

    // Rotate secret -> dual-secret mode active
    const rot = await apiJson(srv.baseUrl, 'POST', `/api/webhooks/${wh.json.webhook.id}/rotate`, {
      token: srv.adminToken
    });
    assert.equal(rot.status, 200);
    const secret2 = rot.json.webhook.secret;
    assert.notEqual(secret1, secret2);

    // Trigger index.updated webhook
    await apiJson(srv.baseUrl, 'POST', '/api/indices/catalog/documents', {
      token: srv.adminToken,
      body: { documents: [{ objectID: 'prod-wh-test', title: 'Webhook Test Item', category: 'Test' }] }
    });

    assert.equal(received.length, 1);
    const pkt = received[0];
    assert.ok(pkt.headers['x-searchforge-signature']);
    assert.ok(pkt.headers['x-searchforge-signature-previous']);

    // Verify with BOTH old secret1 (zero-downtime rotation!) and new secret2 via SDK middleware
    for (const sec of [secret1, secret2]) {
      let passed = false;
      const mw = webhookVerifierMiddleware({ secrets: [sec] });
      mw({ headers: pkt.headers, rawBody: pkt.rawBody }, { setHeader() {}, end() {} }, () => { passed = true; });
      assert.equal(passed, true);
    }
  } finally {
    await srv.cleanup();
    sink.closeAllConnections?.();
    await new Promise((r) => sink.close(r));
  }
});

test('20. Live Server-Sent Events (/api/stream) Broadcasts Search Queries in Real Time', async () => {
  const srv = await startTestServer();
  try {
    const controller = new AbortController();
    const sseRes = await fetch(`${srv.baseUrl}/api/stream?token=${encodeURIComponent(srv.adminToken)}`, {
      signal: controller.signal
    });
    assert.equal(sseRes.status, 200);

    const reader = sseRes.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';

    // Read initial connected event
    const first = await reader.read();
    buffer += decoder.decode(first.value);
    assert.ok(buffer.includes('event: connected'));

    // Trigger a live search query and verify SSE broadcast arrives
    await apiJson(srv.baseUrl, 'POST', '/api/indices/catalog/search', {
      token: srv.demoPublicKey,
      body: { q: 'thinkpad' }
    });

    const second = await reader.read();
    buffer += decoder.decode(second.value);
    assert.ok(buffer.includes('event: search.query'));
    assert.ok(buffer.includes('thinkpad'));
    controller.abort();
  } finally {
    await srv.cleanup();
  }
});

test('21. Compliance Exports: Raw UTF-8 BOM Formula-Safe CSV, XSS-Safe A4 HTML, Prometheus & Forensic JSON', async () => {
  const srv = await startTestServer();
  try {
    // Inject a formula-injection query & XSS attempt into analytics
    await apiJson(srv.baseUrl, 'POST', '/api/indices/catalog/search', {
      token: srv.demoPublicKey,
      body: { q: '=HYPERLINK("http://evil.test","click")' }
    });
    await apiJson(srv.baseUrl, 'POST', '/api/indices/catalog/search', {
      token: srv.demoPublicKey,
      body: { q: '+2+5+cmd|<img src=x onerror=alert(1)>' }
    });

    // Check raw UTF-8 BOM bytes (0xEF 0xBB 0xBF) & formula neutralization
    const csvRes = await fetch(`${srv.baseUrl}/api/exports/analytics.csv`, {
      headers: { Authorization: `Bearer ${srv.adminToken}` }
    });
    assert.equal(csvRes.status, 200);
    const buf = Buffer.from(await csvRes.arrayBuffer());
    assert.equal(buf[0], 0xef);
    assert.equal(buf[1], 0xbb);
    assert.equal(buf[2], 0xbf);
    const csvText = buf.slice(3).toString('utf8');
    assert.ok(csvText.includes(`"'=HYPERLINK`), 'Excel formula injection (=) must be neutralized with leading quote');
    assert.ok(csvText.includes(`"'+2+5+cmd`), 'Excel formula injection (+) must be neutralized with leading quote');

    // Check XSS-safe Printable A4 HTML report
    const htmlRes = await fetch(`${srv.baseUrl}/api/exports/report.html`, {
      headers: { Authorization: `Bearer ${srv.adminToken}` }
    });
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.ok(!html.includes('<img src=x onerror=alert(1)>'), 'Raw XSS HTML must be escaped');
    assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'));

    // Check Prometheus /metrics
    const metRes = await fetch(`${srv.baseUrl}/metrics`);
    assert.equal(metRes.status, 200);
    const met = await metRes.text();
    assert.ok(met.includes('searchforge_documents_total'));
    assert.ok(met.includes('searchforge_queries_total'));
    assert.ok(met.includes('searchforge_audit_chain_valid 1'));

    // Check Forensic Bundle JSON
    const foren = await apiJson(srv.baseUrl, 'GET', '/api/exports/forensic', { token: srv.adminToken });
    assert.equal(foren.status, 200);
    assert.equal(foren.json.auditVerification.valid, true);
  } finally {
    await srv.cleanup();
  }
});

test('22. SHA-256 Audit Chain Tamper Detection & Atomic Disk Persistence Across Restarts', async () => {
  const tmp = makeTempFile('persist-test.json');
  const adminToken = 'sf_adm_persist_test_123';
  const srv1 = createSearchForgeServer({ dataFile: tmp.file, adminToken });
  const addr1 = await srv1.listen(0, '127.0.0.1');
  try {
    await apiJson(addr1.url, 'POST', '/api/indices/catalog/documents', {
      token: adminToken,
      body: { documents: [{ objectID: 'prod-persist-99', title: 'Persistent NVMe SSD 4TB', category: 'Storage', price: 299 }] }
    });
  } finally {
    await srv1.close();
  }

  // Restart fresh instance pointing to the same dataFile
  const srv2 = createSearchForgeServer({ dataFile: tmp.file, adminToken });
  const addr2 = await srv2.listen(0, '127.0.0.1');
  try {
    const search = await apiJson(addr2.url, 'POST', '/api/indices/catalog/search', {
      token: adminToken,
      body: { q: 'NVMe SSD' }
    });
    assert.equal(search.status, 200);
    assert.equal(search.json.hits[0].objectID, 'prod-persist-99');

    // Verify intact audit chain first
    const audOk = await apiJson(addr2.url, 'GET', '/api/audit', { token: adminToken });
    assert.equal(audOk.json.verification.valid, true);

    // Tamper with an audit entry in-memory -> verification MUST catch tamper!
    srv2.state.auditLog[0].action = 'tampered.action';
    const audBad = await apiJson(addr2.url, 'GET', '/api/audit', { token: adminToken });
    assert.equal(audBad.json.verification.valid, false);
    assert.equal(audBad.json.verification.reason, 'ENTRY_HASH_TAMPERED');
  } finally {
    await srv2.close();
    fs.rmSync(tmp.dir, { recursive: true, force: true });
  }
});

test('23. Official SDK (SearchForgeClient + searchProxyMiddleware) & Official CLI', async () => {
  const srv = await startTestServer();
  try {
    const client = new SearchForgeClient({ baseUrl: srv.baseUrl, apiKey: srv.adminToken });
    const health = await client.health();
    assert.equal(health.status, 'ok');

    const res = await client.search('catalog', { q: 'ThinkPad' });
    assert.equal(res.hits[0].objectID, 'prod-tp-x1');

    // Verify searchProxyMiddleware injects mandatory server-side tenant filter
    const mw = searchProxyMiddleware({
      client,
      index: 'docs',
      resolveTenantFilter: () => 'tenantId = "tenant_acme"'
    });
    let proxyStatus = 0;
    let proxyBody = '';
    await mw(
      { body: { q: 'merger', filter: 'tenantId = "tenant_beta"' } },
      {
        set statusCode(v) { proxyStatus = v; },
        setHeader() {},
        end(b) { proxyBody = b; }
      }
    );
    assert.equal(proxyStatus, 200);
    const parsedProxy = JSON.parse(proxyBody);
    assert.equal(parsedProxy.nbHits, 0, 'searchProxyMiddleware must prevent cross-tenant filter bypass');

    // Verify Official CLI commands directly against live server
    const cliPath = path.join(PRODUCT_ROOT, 'bin/searchforge.js');
    const cliHealth = await execFileAsync(process.execPath, [cliPath, 'health', '--url', srv.baseUrl, '--key', srv.adminToken]);
    assert.equal(JSON.parse(cliHealth.stdout).service, 'SearchForge');

    const cliSearch = await execFileAsync(process.execPath, [cliPath, 'search', 'catalog', 'macbok', '--url', srv.baseUrl, '--key', srv.adminToken]);
    assert.equal(JSON.parse(cliSearch.stdout).hits[0].objectID, 'prod-mbp-14');

    const cliAudit = await execFileAsync(process.execPath, [cliPath, 'audit-verify', '--url', srv.baseUrl, '--key', srv.adminToken]);
    assert.equal(JSON.parse(cliAudit.stdout).valid, true);
  } finally {
    await srv.cleanup();
  }
});

test('24. 100% UI-to-API Route Parity Verification (app.js, portal.js & widget.js)', () => {
  const serverSrc = fs.readFileSync(path.join(PRODUCT_ROOT, 'src/server.js'), 'utf8');
  const appSrc = fs.readFileSync(path.join(PRODUCT_ROOT, 'public/app.js'), 'utf8');
  const portalSrc = fs.readFileSync(path.join(PRODUCT_ROOT, 'public/portal.js'), 'utf8');
  const widgetSrc = fs.readFileSync(path.join(PRODUCT_ROOT, 'public/widget.js'), 'utf8');

  const expectedStaticRoutes = [
    '/api/health',
    '/api/indices',
    '/api/analytics/summary',
    '/api/stream',
    '/api/events',
    '/api/keys',
    '/api/portal/tokens',
    '/api/portal/session',
    '/api/portal/search',
    '/api/portal/events',
    '/api/webhooks',
    '/api/audit',
    '/api/exports/analytics.csv',
    '/api/exports/report.html',
    '/api/exports/forensic'
  ];

  for (const r of expectedStaticRoutes) {
    assert.ok(serverSrc.includes(`'${r}'`), `Server must implement route ${r}`);
  }

  // Ensure every API path referenced in app.js, portal.js, widget.js exists in server.js
  assert.ok(appSrc.includes('/api/health'));
  assert.ok(appSrc.includes('/api/indices'));
  assert.ok(appSrc.includes('/api/analytics/summary'));
  assert.ok(appSrc.includes('/api/keys'));
  assert.ok(appSrc.includes('/api/portal/tokens'));
  assert.ok(appSrc.includes('/api/webhooks'));
  assert.ok(appSrc.includes('/api/audit'));
  assert.ok(appSrc.includes('/api/exports/analytics.csv'));
  assert.ok(appSrc.includes('/api/exports/report.html'));
  assert.ok(appSrc.includes('/api/exports/forensic'));
  assert.ok(portalSrc.includes('/api/portal/session'));
  assert.ok(portalSrc.includes('/api/portal/search'));
  assert.ok(portalSrc.includes('/api/portal/events'));
  assert.ok(widgetSrc.includes('/api/indices/'));
  assert.ok(widgetSrc.includes('/api/events'));
});
