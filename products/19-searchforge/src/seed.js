import { appendAuditEntry, sha256Hex } from './security.js';

export function buildSeedState({ demoPublicKeyRaw = 'sf_pub_demo_public_search_key_2026' } = {}) {
  const now = new Date().toISOString();
  const state = {
    version: 1,
    createdAt: now,
    indices: {
      catalog: {
        name: 'catalog',
        description: 'Headless E-Commerce & Hardware Storefront Catalog (with internal cost protection)',
        settings: {
          searchableAttributes: [
            { field: 'title', weight: 4.5 },
            { field: 'sku', weight: 5.0 },
            { field: 'brand', weight: 3.0 },
            { field: 'tags', weight: 2.5 },
            { field: 'category', weight: 2.0 },
            { field: 'description', weight: 1.2 }
          ],
          filterableAttributes: ['category', 'brand', 'tags', 'inStock', 'price', 'marginTier', 'tenantId', 'rating'],
          sortableAttributes: ['price', 'rating', 'popularity', 'updatedAt'],
          displayedAttributes: ['*'],
          unretrievableAttributes: ['internalCostCents', 'supplierSecretNotes'],
          rankingRules: ['inStock:desc', 'popularity:desc'],
          stopWords: ['a', 'an', 'and', 'are', 'as', 'at', 'be', 'by', 'for', 'from', 'in', 'is', 'it', 'of', 'on', 'or', 'that', 'the', 'to', 'with'],
          bm25: { k1: 1.2, b: 0.75 },
          typoTolerance: {
            enabled: true,
            minWordSizeFor1Typo: 4,
            minWordSizeFor2Typos: 8,
            disableOnAttributes: ['sku']
          }
        },
        documents: {
          'prod-mbp-14': {
            objectID: 'prod-mbp-14',
            sku: 'APL-MBP14-M4',
            title: 'MacBook Pro 14 M4 Pro Workstation',
            brand: 'Apple',
            category: 'Laptops',
            tags: ['laptop', 'ultrabook', 'developer', 'macos', 'ai-ready'],
            description: 'High-performance developer laptop with Liquid Retina XDR display, 24GB unified memory, and 18-hour battery life.',
            price: 1999,
            rating: 4.9,
            popularity: 98,
            inStock: true,
            marginTier: 'high',
            tenantId: 'store_global',
            internalCostCents: 132000,
            supplierSecretNotes: 'Direct Apple channel rebate 12%',
            updatedAt: '2026-12-01T08:00:00Z'
          },
          'prod-xps-15': {
            objectID: 'prod-xps-15',
            sku: 'DEL-XPS15-OLED',
            title: 'Dell XPS 15 OLED Creator Notebook',
            brand: 'Dell',
            category: 'Laptops',
            tags: ['laptop', 'notebook', 'windows', 'oled', 'creator'],
            description: 'Precision aluminum ultrabook with 3.5K OLED touch display and NVIDIA RTX graphics for video and engineering workloads.',
            price: 1649,
            rating: 4.7,
            popularity: 86,
            inStock: true,
            marginTier: 'high',
            tenantId: 'store_global',
            internalCostCents: 112000,
            supplierSecretNotes: 'Distributor Q4 promo',
            updatedAt: '2026-12-02T08:00:00Z'
          },
          'prod-tp-x1': {
            objectID: 'prod-tp-x1',
            sku: 'LNV-X1C-G12',
            title: 'ThinkPad X1 Carbon Gen 12 Enterprise Laptop',
            brand: 'Lenovo',
            category: 'Laptops',
            tags: ['laptop', 'linux', 'enterprise', 'lightweight'],
            description: 'Featherweight 1.09kg carbon-fiber notebook built for Linux engineers and enterprise security teams.',
            price: 1529,
            rating: 4.8,
            popularity: 91,
            inStock: true,
            marginTier: 'medium',
            tenantId: 'store_global',
            internalCostCents: 104000,
            supplierSecretNotes: 'B2B bulk pricing tier',
            updatedAt: '2026-11-28T08:00:00Z'
          },
          'prod-mech-kb': {
            objectID: 'prod-mech-kb',
            sku: 'KCH-Q1-PRO',
            title: 'Keychron Q1 Pro Wireless Mechanical Keyboard',
            brand: 'Keychron',
            category: 'Accessories',
            tags: ['keyboard', 'mechanical', 'wireless', 'qmk', 'ergonomic'],
            description: 'CNC machined aluminum wireless mechanical keyboard with hot-swappable tactile switches and QMK/VIA support.',
            price: 199,
            rating: 4.8,
            popularity: 94,
            inStock: true,
            marginTier: 'high',
            tenantId: 'store_global',
            internalCostCents: 8900,
            supplierSecretNotes: 'High margin accessory',
            updatedAt: '2026-12-03T08:00:00Z'
          },
          'prod-vn-phone': {
            objectID: 'prod-vn-phone',
            sku: 'SGF-PHN-5G',
            title: 'Điện thoại Thông minh ProMax 5G Titanium',
            brand: 'VietTech',
            category: 'Phones',
            tags: ['dien-thoai', 'smartphone', '5g', 'camera'],
            description: 'Điện thoại thông minh màn hình AMOLED 120Hz, sạc nhanh 100W và camera quang học chuyên nghiệp.',
            price: 890,
            rating: 4.6,
            popularity: 88,
            inStock: true,
            marginTier: 'medium',
            tenantId: 'store_vn',
            internalCostCents: 54000,
            supplierSecretNotes: 'VN distributor net 30',
            updatedAt: '2026-12-03T10:00:00Z'
          },
          'prod-old-hub': {
            objectID: 'prod-old-hub',
            sku: 'LEG-USB-HUB1',
            title: 'Legacy USB 2.0 Budget Hub (Discontinued)',
            brand: 'Generic',
            category: 'Accessories',
            tags: ['usb', 'hub', 'legacy', 'laptop'],
            description: 'Older USB hub scheduled for retirement and hidden by merchandising rules.',
            price: 19,
            rating: 2.9,
            popularity: 12,
            inStock: false,
            marginTier: 'low',
            tenantId: 'store_global',
            internalCostCents: 600,
            supplierSecretNotes: 'Clearance discontinued',
            updatedAt: '2025-05-01T08:00:00Z'
          }
        },
        synonyms: [
          {
            id: 'syn_laptop_family',
            type: 'twoway',
            input: null,
            synonyms: ['laptop', 'notebook', 'ultrabook'],
            enabled: true,
            updatedAt: now
          },
          {
            id: 'syn_macbook_oneway',
            type: 'oneway',
            input: 'mac',
            synonyms: ['macbook', 'apple'],
            enabled: true,
            updatedAt: now
          }
        ],
        rules: [
          {
            id: 'rule_laptop_merch',
            name: 'Laptop Promo Banner & Hide Legacy Hub',
            enabled: true,
            priority: 20,
            activeFrom: null,
            activeUntil: null,
            condition: { anchoring: 'contains', pattern: 'laptop', context: null },
            consequence: {
              pin: [{ objectID: 'prod-mbp-14', position: 0 }],
              hide: ['prod-old-hub'],
              boostFilters: [{ filter: 'marginTier = "high"', multiplier: 1.4 }],
              banner: {
                title: 'Developer Workstation Sale',
                body: 'Free 2-day shipping on all high-memory developer laptops this week.',
                ctaText: 'Compare Workstations',
                ctaUrl: '/deals/workstations'
              },
              redirect: null,
              replaceQuery: null
            },
            updatedAt: now
          },
          {
            id: 'rule_pricing_redirect',
            name: 'Pricing Intent Redirect',
            enabled: true,
            priority: 30,
            activeFrom: null,
            activeUntil: null,
            condition: { anchoring: 'exact', pattern: 'pricing', context: null },
            consequence: {
              pin: [],
              hide: [],
              boostFilters: [],
              banner: null,
              redirect: '/pricing',
              replaceQuery: null
            },
            updatedAt: now
          }
        ],
        createdAt: now,
        updatedAt: now
      },
      docs: {
        name: 'docs',
        description: 'Multi-Tenant SaaS Documentation & Knowledge Base Index',
        settings: {
          searchableAttributes: [
            { field: 'title', weight: 4.0 },
            { field: 'section', weight: 2.5 },
            { field: 'tags', weight: 2.0 },
            { field: 'body', weight: 1.0 }
          ],
          filterableAttributes: ['tenantId', 'section', 'visibility', 'tags'],
          sortableAttributes: ['updatedAt', 'popularity'],
          displayedAttributes: ['*'],
          unretrievableAttributes: ['internalAuthorEmail'],
          rankingRules: ['popularity:desc'],
          stopWords: ['a', 'an', 'and', 'the', 'to', 'of', 'in', 'for', 'on', 'with'],
          bm25: { k1: 1.2, b: 0.75 },
          typoTolerance: { enabled: true, minWordSizeFor1Typo: 4, minWordSizeFor2Typos: 8, disableOnAttributes: [] }
        },
        documents: {
          'doc-acme-sso': {
            objectID: 'doc-acme-sso',
            tenantId: 'tenant_acme',
            title: 'Configuring SAML 2.0 Single Sign-On for Acme Corp',
            section: 'Security',
            visibility: 'private',
            tags: ['sso', 'saml', 'okta', 'enterprise'],
            body: 'Step-by-step guide to connect Okta or Azure AD SAML 2.0 identity providers with instant SCIM directory sync.',
            popularity: 95,
            internalAuthorEmail: 'sec-ops@internal.local',
            updatedAt: '2026-12-01T12:00:00Z'
          },
          'doc-acme-webhooks': {
            objectID: 'doc-acme-webhooks',
            tenantId: 'tenant_acme',
            title: 'Verifying HMAC-SHA256 Webhook Signatures',
            section: 'Developers',
            visibility: 'public',
            tags: ['webhooks', 'hmac', 'security', 'nodejs'],
            body: 'Validate incoming webhook payloads using dual-secret rotation and constant-time comparison to prevent replay attacks.',
            popularity: 90,
            internalAuthorEmail: 'devrel@internal.local',
            updatedAt: '2026-12-02T12:00:00Z'
          },
          'doc-beta-secret': {
            objectID: 'doc-beta-secret',
            tenantId: 'tenant_beta',
            title: 'Beta Corp Confidential Merger Runbook',
            section: 'Internal',
            visibility: 'private',
            tags: ['confidential', 'merger', 'sso'],
            body: 'Strictly isolated Beta Corp internal procedure that must never appear in Acme Corp tenant search results.',
            popularity: 99,
            internalAuthorEmail: 'legal@beta.local',
            updatedAt: '2026-12-03T12:00:00Z'
          }
        },
        synonyms: [],
        rules: [],
        createdAt: now,
        updatedAt: now
      }
    },
    apiKeys: [
      {
        id: 'key_demo_pub_catalog',
        label: 'Public Storefront Search Key (Catalog Only)',
        role: 'public',
        keyHash: sha256Hex(demoPublicKeyRaw),
        keyPrefix: demoPublicKeyRaw.slice(0, 14) + '...',
        allowedIndices: ['catalog'],
        restrictFilter: '',
        rateLimitPerMin: 240,
        revoked: false,
        createdAt: now
      }
    ],
    revokedJtis: [],
    webhooks: [],
    webhookDeliveries: [],
    analytics: {
      queries: [
        { queryId: 'qry_seed_1', ts: now, index: 'catalog', query: 'laptop', normalizedQuery: 'laptop', nbHits: 3, processingTimeMs: 0.42, appliedRules: ['rule_laptop_merch'], userToken: 'u_demo_1', source: 'widget' },
        { queryId: 'qry_seed_2', ts: now, index: 'catalog', query: 'mechanical keyboard', normalizedQuery: 'mechanical keyboard', nbHits: 1, processingTimeMs: 0.31, appliedRules: [], userToken: 'u_demo_2', source: 'api' },
        { queryId: 'qry_seed_3', ts: now, index: 'catalog', query: 'gpu docking station', normalizedQuery: 'gpu docking station', nbHits: 0, processingTimeMs: 0.25, appliedRules: [], userToken: 'u_demo_3', source: 'widget' },
        { queryId: 'qry_seed_4', ts: now, index: 'catalog', query: 'thunderbolt dock', normalizedQuery: 'thunderbolt dock', nbHits: 0, processingTimeMs: 0.21, appliedRules: [], userToken: 'u_demo_4', source: 'widget' }
      ],
      events: [
        { id: 'evt_seed_1', ts: now, type: 'click', index: 'catalog', queryId: 'qry_seed_1', objectID: 'prod-mbp-14', position: 0, revenueCents: 0, userToken: 'u_demo_1' },
        { id: 'evt_seed_2', ts: now, type: 'conversion', index: 'catalog', queryId: 'qry_seed_1', objectID: 'prod-mbp-14', position: 0, revenueCents: 199900, userToken: 'u_demo_1' }
      ]
    },
    auditLog: []
  };

  appendAuditEntry(state.auditLog, {
    actor: 'system',
    action: 'factory.bootstrap',
    resource: 'system',
    details: { indices: ['catalog', 'docs'], seededDocuments: 9 }
  });

  return state;
}
