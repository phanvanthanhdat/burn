import {
  createWorkspace,
  createBoard,
  upsertCustomer,
  createPost,
  addVote,
  addComment
} from './board-engine.js';
import { createChangelog, toggleChangelogReaction, addChangelogFeedback } from './changelog-engine.js';

export function createEmptyState() {
  return {
    version: 1,
    workspaces: [],
    boards: [],
    customers: [],
    posts: [],
    votes: [],
    comments: [],
    changelogs: [],
    statusNotifications: [],
    webhooks: [],
    webhookDeliveries: [],
    apiTokens: [],
    revokedPortalJtis: [],
    auditLog: []
  };
}

export function createSeedState() {
  const state = createEmptyState();
  const baseTime = Date.now() - 10 * 24 * 3600 * 1000;
  const isoAt = (dayOffset) => new Date(baseTime + dayOffset * 24 * 3600 * 1000).toISOString();

  // Workspace 1: Acme Cloud Platform
  const wsAcme = createWorkspace(
    state,
    {
      name: 'Acme Cloud Platform',
      slug: 'acme-cloud',
      brandName: 'Acme Cloud',
      primaryColor: '#6366f1',
      publicAccess: true,
      moderationMode: 'open',
      showPublicVoteCounts: true
    },
    'seed',
    isoAt(0)
  );

  // Workspace 2: NovaDev API (secondary workspace for multi-tenant isolation)
  const wsNova = createWorkspace(
    state,
    {
      name: 'NovaDev API',
      slug: 'novadev-api',
      brandName: 'NovaDev',
      primaryColor: '#0ea5e9',
      publicAccess: true,
      moderationMode: 'require_approval',
      showPublicVoteCounts: true
    },
    'seed',
    isoAt(0)
  );

  // Boards for Acme Cloud
  const bFeatures = createBoard(
    state,
    {
      workspaceId: wsAcme.id,
      name: 'Feature Requests',
      slug: 'features',
      description: 'Vote on upcoming capabilities for Acme Cloud Platform.',
      categories: ['Security', 'Analytics', 'Workflow', 'API', 'UX']
    },
    'seed',
    isoAt(0)
  );

  const bIntegrations = createBoard(
    state,
    {
      workspaceId: wsAcme.id,
      name: 'Integrations',
      slug: 'integrations',
      description: 'Connect Acme Cloud with your CRM, BI, and DevOps stack.',
      categories: ['CRM', 'DevOps', 'Data Warehouse', 'Messaging']
    },
    'seed',
    isoAt(0)
  );

  // Board for NovaDev
  const bNovaApi = createBoard(
    state,
    {
      workspaceId: wsNova.id,
      name: 'SDK & API Roadmap',
      slug: 'sdk-api',
      description: 'Developer experience & API endpoints.',
      categories: ['SDK', 'Webhooks', 'Rate Limits']
    },
    'seed',
    isoAt(0)
  );

  // Customers for Acme Cloud (including 2 users at the same Enterprise account: FinCore Global)
  const cFinCore1 = upsertCustomer(
    state,
    {
      workspaceId: wsAcme.id,
      externalId: 'usr_fc_01',
      email: 'vp.eng@fincore.example',
      name: 'Elena Vance',
      company: 'FinCore Global',
      accountId: 'acct_fincore',
      plan: 'enterprise',
      mrrCents: 450000, // $4,500 MRR = $54,000 ARR
      seats: 85,
      tags: ['soc2', 'strategic']
    },
    'seed',
    isoAt(1)
  );

  const cFinCore2 = upsertCustomer(
    state,
    {
      workspaceId: wsAcme.id,
      externalId: 'usr_fc_02',
      email: 'secops@fincore.example',
      name: 'Marcus Chen',
      company: 'FinCore Global',
      accountId: 'acct_fincore', // Same accountId! Must not double-count ARR
      plan: 'enterprise',
      mrrCents: 450000,
      seats: 85,
      tags: ['soc2']
    },
    'seed',
    isoAt(1)
  );

  const cHyperScale = upsertCustomer(
    state,
    {
      workspaceId: wsAcme.id,
      externalId: 'usr_hs_01',
      email: 'cto@hyperscale.example',
      name: 'Priya Patel',
      company: 'HyperScale Labs',
      accountId: 'acct_hyperscale',
      plan: 'enterprise',
      mrrCents: 300000, // $3,000 MRR = $36,000 ARR
      seats: 50,
      tags: ['enterprise']
    },
    'seed',
    isoAt(1)
  );

  const cBrightShop = upsertCustomer(
    state,
    {
      workspaceId: wsAcme.id,
      externalId: 'usr_bs_01',
      email: 'product@brightshop.example',
      name: 'Liam OConnor',
      company: 'BrightShop Commerce',
      accountId: 'acct_brightshop',
      plan: 'growth',
      mrrCents: 75000, // $750 MRR = $9,000 ARR
      seats: 18
    },
    'seed',
    isoAt(1)
  );

  const cIndie = upsertCustomer(
    state,
    {
      workspaceId: wsAcme.id,
      externalId: 'usr_in_01',
      email: 'founder@indietools.example',
      name: 'Sora Takahashi',
      company: 'IndieTools Studio',
      accountId: 'acct_indietools',
      plan: 'starter',
      mrrCents: 9900, // $99 MRR = $1,188 ARR
      seats: 3
    },
    'seed',
    isoAt(1)
  );

  // Customer for NovaDev
  const cNovaDev = upsertCustomer(
    state,
    {
      workspaceId: wsNova.id,
      externalId: 'usr_nd_01',
      email: 'lead@orbitdev.example',
      name: 'Devon Brooks',
      company: 'OrbitDev Inc',
      accountId: 'acct_orbitdev',
      plan: 'growth',
      mrrCents: 120000,
      seats: 20
    },
    'seed',
    isoAt(1)
  );

  // Feature Posts for Acme Cloud
  const pSso = createPost(
    state,
    {
      boardId: bFeatures.id,
      title: 'SAML 2.0 SSO & SCIM Directory Provisioning',
      description: 'Allow Enterprise IT admins to configure Okta/Entra ID SAML SSO with automatic group-to-role SCIM syncing.',
      category: 'Security',
      tags: ['enterprise', 'sso', 'scim'],
      status: 'in_progress',
      eta: 'Q1 2026',
      customerId: cFinCore1.id,
      urgency: 'blocker',
      rice: { reach: 45, impact: 3, confidence: 90, effort: 3 }
    },
    { actor: 'pm', nowIso: isoAt(2) }
  );
  addVote(state, pSso.id, { customerId: cFinCore2.id, urgency: 'blocker', note: 'Required for annual SOC2 audit' }, { actor: 'seed', nowIso: isoAt(3) });
  addVote(state, pSso.id, { customerId: cHyperScale.id, urgency: 'blocker', opportunityArrCents: 2400000, onBehalfBy: 'AE: Jordan', note: 'Expansion deal contingent on SCIM' }, { actor: 'cs', nowIso: isoAt(4) });

  addComment(state, pSso.id, {
    authorName: 'Acme Product Team',
    authorRole: 'pm',
    body: 'SCIM 2.0 group mapping is in final QA and rolling out to Enterprise early-access cohorts next week.',
    isOfficial: true,
    isInternal: false
  }, { actor: 'pm', nowIso: isoAt(5) });

  addComment(state, pSso.id, {
    authorName: 'AE: Jordan',
    authorRole: 'sales',
    body: 'INTERNAL: FinCore renewal ($54k ARR) and HyperScale +$24k expansion depend on shipping before March 30.',
    isOfficial: false,
    isInternal: true
  }, { actor: 'cs', nowIso: isoAt(5) });

  const pSnowflake = createPost(
    state,
    {
      boardId: bIntegrations.id,
      title: 'Native Snowflake & BigQuery Reverse ETL Sync',
      description: 'Schedule incremental hourly exports of usage events and account telemetry straight into Snowflake and BigQuery.',
      category: 'Data Warehouse',
      tags: ['etl', 'bi', 'snowflake'],
      status: 'planned',
      eta: 'Q2 2026',
      customerId: cHyperScale.id,
      urgency: 'important',
      rice: { reach: 80, impact: 2.5, confidence: 80, effort: 4 }
    },
    { actor: 'pm', nowIso: isoAt(3) }
  );
  addVote(state, pSnowflake.id, { customerId: cBrightShop.id, urgency: 'important' }, { actor: 'seed', nowIso: isoAt(4) });

  const pDarkMode = createPost(
    state,
    {
      boardId: bFeatures.id,
      title: 'Custom Role-Based Dashboard Templates',
      description: 'Save and share reusable dashboard layouts per department (Finance, Engineering, CS) with 1-click cloning.',
      category: 'Analytics',
      tags: ['dashboards', 'ux'],
      status: 'under_review',
      customerId: cBrightShop.id,
      urgency: 'nice_to_have',
      rice: { reach: 120, impact: 1.5, confidence: 75, effort: 2 }
    },
    { actor: 'pm', nowIso: isoAt(4) }
  );
  addVote(state, pDarkMode.id, { customerId: cIndie.id, urgency: 'important' }, { actor: 'seed', nowIso: isoAt(6) });

  const pWebhooks = createPost(
    state,
    {
      boardId: bIntegrations.id,
      title: 'Signed Outbound Webhooks with Dual-Secret Rotation',
      description: 'Real-time HMAC-SHA256 webhook events with zero-downtime secret rotation and delivery replay.',
      category: 'DevOps',
      tags: ['webhooks', 'api'],
      status: 'shipped',
      eta: 'Shipped',
      customerId: cFinCore1.id,
      urgency: 'important',
      rice: { reach: 90, impact: 3, confidence: 95, effort: 2 }
    },
    { actor: 'pm', nowIso: isoAt(1) }
  );
  addVote(state, pWebhooks.id, { customerId: cBrightShop.id, urgency: 'important' }, { actor: 'seed', nowIso: isoAt(2) });
  addVote(state, pWebhooks.id, { customerId: cIndie.id, urgency: 'nice_to_have' }, { actor: 'seed', nowIso: isoAt(2) });

  const pSlack = createPost(
    state,
    {
      boardId: bIntegrations.id,
      title: 'Two-Way Slack Digest & Slash Command Triage',
      description: 'Receive daily summary digests in Slack and upvote customer requests directly from support threads.',
      category: 'Messaging',
      tags: ['slack', 'workflow'],
      status: 'under_review',
      customerId: cIndie.id,
      urgency: 'important',
      rice: { reach: 150, impact: 2, confidence: 85, effort: 2 }
    },
    { actor: 'pm', nowIso: isoAt(6) }
  );

  // NovaDev post
  createPost(
    state,
    {
      boardId: bNovaApi.id,
      title: 'GraphQL Federation Subscriptions over SSE',
      description: 'Real-time federated subscription streams with automatic reconnect cursors.',
      category: 'SDK',
      tags: ['graphql', 'sse'],
      status: 'planned',
      eta: 'Q2 2026',
      customerId: cNovaDev.id,
      urgency: 'important',
      rice: { reach: 60, impact: 2, confidence: 80, effort: 3 }
    },
    { actor: 'pm', nowIso: isoAt(4) }
  );

  // Changelog Releases for Acme Cloud
  const { entry: ch1 } = createChangelog(
    state,
    {
      workspaceId: wsAcme.id,
      version: 'v2.4.0',
      title: 'Signed Outbound Webhooks & Dual-Secret Rotation',
      summary: 'Deliver real-time events to your backend with HMAC-SHA256 verification and zero-downtime key rotation.',
      bodyMarkdown: [
        '## What shipped in v2.4.0',
        '- **HMAC-SHA256 Signing**: Every delivery includes `X-Signature` with replay-window timestamps.',
        '- **Dual-Secret Rotation**: Rotate signing secrets safely with zero dropped events.',
        '- **1-Click Replay**: Re-drive failed deliveries directly from the Operations Console.',
        '',
        'Read the [Webhook Verification Guide](https://docs.acmecloud.example/webhooks).'
      ].join('\n'),
      labels: ['new', 'security'],
      linkedPostIds: [pWebhooks.id],
      status: 'published',
      publishedAt: isoAt(7)
    },
    'pm',
    isoAt(7)
  );
  toggleChangelogReaction(state, ch1.id, 'rocket', 'seed_user_1');
  toggleChangelogReaction(state, ch1.id, 'rocket', 'seed_user_2');
  toggleChangelogReaction(state, ch1.id, 'heart', 'seed_user_3');
  addChangelogFeedback(
    state,
    ch1.id,
    {
      sentiment: 'positive',
      message: 'Dual-secret rotation saved our SecOps team hours during quarterly key rollover!',
      authorName: 'Elena Vance',
      customerId: cFinCore1.id
    },
    isoAt(8)
  );

  createChangelog(
    state,
    {
      workspaceId: wsAcme.id,
      version: 'v2.5.0-beta',
      title: 'Enterprise SAML 2.0 & SCIM Preview',
      summary: 'Upcoming early-access release notes for Okta and Microsoft Entra ID provisioning.',
      bodyMarkdown: '## Early Access Highlights\n- Automatic group-to-role mapping via SCIM 2.0.\n- Instant deprovisioning kill-switch.',
      labels: ['new', 'security'],
      linkedPostIds: [pSso.id],
      status: 'draft',
      autoShipLinkedPosts: false
    },
    'pm',
    isoAt(9)
  );

  return state;
}
