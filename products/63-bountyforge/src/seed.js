'use strict';

const { createApiKey } = require('./security');
const {
  createProgram,
  registerResearcher,
  createBudgetPool,
  submitReport,
  triageReport,
  markDuplicate,
  proposePayout,
  approvePayout,
  resolveReport,
  publishDisclosure
} = require('./bounty-engine');
const { createResearcherPortal, evaluateVdpGate } = require('./governance-engine');

function seedDemoData(state) {
  if (state.programs.length > 0) return { alreadySeeded: true };

  const adminKey = createApiKey(state, { name: 'Workspace Admin Key', role: 'admin', actorEmail: 'admin@aegiscloud.example' });
  const cisoKey = createApiKey(state, { name: 'CISO Governance Key', role: 'ciso', actorEmail: 'ciso@aegiscloud.example' });
  const triageKey = createApiKey(state, { name: 'AppSec Triage Lead Key', role: 'triage_lead', actorEmail: 'triage@aegiscloud.example' });
  const financeKey = createApiKey(state, { name: 'Finance Payout Key', role: 'finance', actorEmail: 'finance@aegiscloud.example' });
  const observerKey = createApiKey(state, { name: 'External Auditor Key', role: 'observer', actorEmail: 'auditor@aegiscloud.example' });

  const adminActor = { email: 'admin@aegiscloud.example', role: 'admin' };
  const cisoActor = { email: 'ciso@aegiscloud.example', role: 'ciso' };
  const triageActor = { email: 'triage@aegiscloud.example', role: 'triage_lead' };
  const financeActor = { email: 'finance@aegiscloud.example', role: 'finance' };

  const flagship = createProgram(state, {
    id: 'prg_flagship',
    slug: 'aegiscloud-flagship-bounty',
    name: 'AegisCloud Flagship Platform Bug Bounty',
    type: 'bug_bounty',
    visibility: 'public',
    embargoDays: 90,
    firstResponseSlaHours: 24,
    scopeAssets: [
      { identifier: '*.aegiscloud.example', assetType: 'wildcard', inScope: true, bountyEligible: true, criticality: 'tier1', notes: 'Production SaaS web & API subdomains' },
      { identifier: '203.0.113.0/24', assetType: 'cidr', inScope: true, bountyEligible: true, criticality: 'tier1', notes: 'Edge gateway IPv4 block' },
      { identifier: 'status.aegiscloud.example', assetType: 'domain', inScope: false, bountyEligible: false, criticality: 'excluded', notes: 'Third-party hosted status page' },
      { identifier: 'blog.aegiscloud.example', assetType: 'domain', inScope: false, bountyEligible: false, criticality: 'excluded', notes: 'Marketing CMS out of scope' }
    ]
  }, adminActor);

  const coreVdp = createProgram(state, {
    id: 'prg_core_vdp',
    slug: 'aegiscloud-oss-vdp',
    name: 'AegisCloud Open-Source SDK VDP',
    type: 'vdp',
    visibility: 'public',
    embargoDays: 90,
    firstResponseSlaHours: 48,
    scopeAssets: [
      { identifier: 'github.com/aegiscloud/sdk-js', assetType: 'repo', inScope: true, bountyEligible: false, criticality: 'tier2', notes: 'Hall-of-Fame & Safe Harbor VDP' }
    ]
  }, adminActor);

  const poolFlagship = createBudgetPool(state, {
    id: 'pool_flagship_q4',
    programId: flagship.id,
    name: 'FY26 Q4 Flagship Bounty Pool',
    fiscalPeriod: '2026-Q4',
    allocatedCents: 10000000
  }, financeActor);

  const resMaya = registerResearcher(state, {
    id: 'res_maya',
    handle: 'maya_sec',
    displayName: 'Maya Lin',
    email: 'maya@research.example',
    country: 'US',
    taxFormType: 'W-9',
    taxFormVerified: true,
    payoutMethod: 'ach'
  }, adminActor);

  const resKaito = registerResearcher(state, {
    id: 'res_kaito',
    handle: 'kaito_zero',
    displayName: 'Kaito Sato',
    email: 'kaito@research.example',
    country: 'JP',
    taxFormType: 'W-8BEN',
    taxFormVerified: true,
    payoutMethod: 'wire'
  }, adminActor);

  const resElena = registerResearcher(state, {
    id: 'res_elena',
    handle: 'elena_pwn',
    displayName: 'Elena Popov',
    email: 'elena@research.example',
    country: 'DE',
    taxFormType: 'none',
    taxFormVerified: false,
    payoutMethod: 'wire'
  }, adminActor);

  const researcherKey = createApiKey(state, {
    name: 'Maya Researcher Scoped Key',
    role: 'researcher',
    actorEmail: resMaya.email,
    scopedResearcherId: resMaya.id
  });

  // 1. Critical SSRF -> Triaged -> Paid -> Resolved -> Disclosed
  const sub1 = submitReport(state, {
    id: 'rep_demo_ssrf',
    programId: flagship.id,
    researcherId: resMaya.id,
    title: 'Pre-Auth SSRF in Webhook Previewer Exposes Cloud Metadata',
    description: 'Supplying an IPv4-mapped IPv6 address to /api/preview bypasses hostname denylist and fetches internal metadata.',
    targetAsset: 'api.aegiscloud.example',
    endpoint: '/api/v1/webhooks/preview',
    cweId: 'CWE-918',
    proofOfConcept: 'curl -X POST https://api.aegiscloud.example/api/v1/webhooks/preview -d \'{"url":"http://[::ffff:169.254.169.254]/latest/meta-data/"}\'',
    legalHoldPoc: true
  }, { email: resMaya.email, role: 'researcher' });

  triageReport(state, sub1.report.id, {
    status: 'triaged',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N',
    publicComment: 'Confirmed in production staging mirror. Escalated to P0 remediation.',
    internalNote: 'Confirmed by AppSec; metadata token blocked by IMDSv2 but internal Redis reachable.'
  }, triageActor);

  const pay1 = proposePayout(state, {
    reportId: sub1.report.id,
    budgetPoolId: poolFlagship.id,
    amountCents: 1500000,
    rationale: 'Critical pre-auth SSRF with Scope Changed impact (CVSS 9.3)'
  }, triageActor);
  approvePayout(state, pay1.payout.id, cisoActor);

  resolveReport(state, sub1.report.id, {
    fixCommitSha: 'a1b2c3d4e5f67890',
    fixedVersion: 'v4.12.1',
    cveId: 'CVE-2026-41001'
  }, triageActor);

  publishDisclosure(state, sub1.report.id, {
    summary: 'A Server-Side Request Forgery (SSRF) vulnerability in the webhook preview endpoint allowed bypass of IP filters via IPv4-mapped IPv6 addresses.',
    remediationNotes: 'Upgraded URL validator to decode IPv4-mapped IPv6 hex/dotted addresses before private range enforcement in v4.12.1.'
  }, cisoActor);

  // 2. High IDOR -> Triaged & Remediating
  const sub2 = submitReport(state, {
    id: 'rep_demo_idor',
    programId: flagship.id,
    researcherId: resKaito.id,
    title: 'Cross-Tenant IDOR in Billing Invoice Export Endpoint',
    description: 'Manipulating invoiceId parameter returns another tenant summary JSON when org header is omitted.',
    targetAsset: 'app.aegiscloud.example',
    endpoint: '/api/v2/invoices/export',
    cweId: 'CWE-639',
    proofOfConcept: 'GET /api/v2/invoices/export?invoiceId=inv_99120 HTTP/1.1'
  }, { email: resKaito.email, role: 'researcher' });

  triageReport(state, sub2.report.id, {
    status: 'remediating',
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N',
    publicComment: 'Validated cross-tenant read (Scope Changed S:C -> CVSS 7.7 High). Engineering patch in QA.'
  }, triageActor);

  // 3. New Medium XSS awaiting triage
  submitReport(state, {
    id: 'rep_demo_xss',
    programId: flagship.id,
    researcherId: resElena.id,
    title: 'Stored XSS in Custom Webhook Template Description Field',
    description: 'Unsanitized markdown link scheme allows javascript: execution in legacy audit view.',
    targetAsset: 'console.aegiscloud.example',
    endpoint: '/settings/webhooks',
    cweId: 'CWE-79',
    proofOfConcept: '[click](javascript:alert(document.domain))'
  }, { email: resElena.email, role: 'researcher' });

  // 4. Duplicate of IDOR
  const sub4 = submitReport(state, {
    id: 'rep_demo_dup',
    programId: flagship.id,
    researcherId: resElena.id,
    title: 'Cross-Tenant IDOR on Billing Invoice Export Endpoint',
    description: 'Same invoiceId parameter allows reading other organizations invoices.',
    targetAsset: 'app.aegiscloud.example',
    endpoint: '/api/v2/invoices/export',
    cweId: 'CWE-639',
    proofOfConcept: 'GET /api/v2/invoices/export?invoiceId=inv_99121'
  }, { email: resElena.email, role: 'researcher' });
  markDuplicate(state, sub4.report.id, sub2.report.id, triageActor);

  // Create demo PIN-gated Researcher Portal for Maya
  const mayaPortal = createResearcherPortal(state, {
    slug: 'maya-sec',
    researcherId: resMaya.id,
    pin: '739104'
  }, adminActor);

  evaluateVdpGate(state, { issueCertificate: true }, cisoActor);

  return {
    alreadySeeded: false,
    programs: [flagship.id, coreVdp.id],
    demoKeys: {
      admin: adminKey.rawKey,
      ciso: cisoKey.rawKey,
      triage_lead: triageKey.rawKey,
      finance: financeKey.rawKey,
      researcher: researcherKey.rawKey,
      observer: observerKey.rawKey
    },
    demoPortal: {
      slug: mayaPortal.slug,
      pin: '739104',
      researcherId: resMaya.id
    }
  };
}

module.exports = { seedDemoData };
