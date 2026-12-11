import { ensureVaultKeyRing, appendAuditEntry } from './security.js';
import { createForm, createWorkflowRule, ingestSubmission, updateSubmissionCrm } from './form-engine.js';

export function createInitialState(masterSecret) {
  const state = {
    version: 1,
    createdAt: new Date().toISOString(),
    vaultKeys: [],
    forms: [],
    submissions: [],
    workflowRules: [],
    webhooks: [],
    webhookDeliveries: [],
    apiTokens: [],
    revokedPortalJtis: [],
    auditLog: []
  };

  ensureVaultKeyRing(state, masterSecret);

  // 1. Enterprise SaaS Demo Request Form
  const demoForm = createForm(
    state,
    {
      name: 'Enterprise SaaS Demo Request',
      clientName: 'Acme Cloud Corp',
      description: 'High-intent B2B demo intake with budget routing and AES-256-GCM encrypted contact PII.',
      allowedOrigins: ['*'],
      retentionDays: 180,
      thankYouMessage: 'Thanks! A solutions architect will reach out within 2 business hours.',
      fields: [
        { name: 'full_name', label: 'Full Name', type: 'text', required: true, pii: true, placeholder: 'Jane Doe' },
        { name: 'email', label: 'Work Email', type: 'email', required: true, pii: true, placeholder: 'jane@company.com' },
        { name: 'phone', label: 'Phone', type: 'phone', required: false, pii: true, placeholder: '+1 415 555 0199' },
        { name: 'company', label: 'Company', type: 'text', required: true, pii: false, placeholder: 'Acme Inc.' },
        { name: 'budget', label: 'Annual Budget (USD)', type: 'currency', required: true, pii: false, min: 0 },
        { name: 'plan_interest', label: 'Plan', type: 'select', required: false, pii: false, options: ['Starter', 'Growth', 'Enterprise'] },
        { name: 'message', label: 'Use Case', type: 'textarea', required: false, pii: false }
      ]
    },
    { actor: 'seed' }
  );

  // 2. Agency Website Audit Lead Form
  const agencyForm = createForm(
    state,
    {
      name: 'Agency Website Audit Lead',
      clientName: 'Northstar Digital Agency',
      description: 'Client-facing marketing audit intake with strict disposable-email blocking.',
      allowedOrigins: ['*'],
      retentionDays: 90,
      fields: [
        { name: 'full_name', label: 'Name', type: 'text', required: true, pii: true },
        { name: 'email', label: 'Email', type: 'email', required: true, pii: true },
        { name: 'website', label: 'Website URL', type: 'url', required: true, pii: false },
        { name: 'service', label: 'Service Needed', type: 'select', required: true, pii: false, options: ['SEO Audit', 'CRO Redesign', 'Paid Media'] },
        { name: 'notes', label: 'Goals', type: 'textarea', required: false, pii: false }
      ]
    },
    { actor: 'seed' }
  );

  // 3. Customer Support Escalation Form
  const supportForm = createForm(
    state,
    {
      name: 'Priority Support Escalation',
      clientName: 'Acme Cloud Corp',
      description: 'Urgent customer incident intake with automatic priority tagging.',
      allowedOrigins: ['*'],
      retentionDays: 365,
      fields: [
        { name: 'email', label: 'Reporter Email', type: 'email', required: true, pii: true },
        { name: 'severity', label: 'Severity', type: 'select', required: true, pii: false, options: ['low', 'medium', 'high', 'critical'] },
        { name: 'subject', label: 'Subject', type: 'text', required: true, pii: false },
        { name: 'details', label: 'Issue Details', type: 'textarea', required: true, pii: false }
      ]
    },
    { actor: 'seed' }
  );

  // Conditional Workflow Rules
  createWorkflowRule(
    state,
    {
      formId: demoForm.id,
      name: 'Enterprise High-Budget Fast-Track',
      priority: 1,
      logic: 'all',
      conditions: [{ field: 'budget', op: 'gte', value: 25000 }],
      actions: [
        { type: 'tag', tag: 'enterprise' },
        { type: 'tag', tag: 'vip-budget' },
        { type: 'assign', assignee: 'vp-sales@acmecloud.io', status: 'qualified' },
        {
          type: 'auto_reply',
          subjectTemplate: 'Priority Demo Scheduled for {{company}}',
          bodyTemplate: 'Hi {{full_name}}, thanks for sharing your ${{budget}} initiative at {{company}}. Our VP of Sales has been assigned.'
        }
      ]
    },
    { actor: 'seed' }
  );

  createWorkflowRule(
    state,
    {
      formId: agencyForm.id,
      name: 'CRO Redesign Specialist Router',
      priority: 2,
      logic: 'all',
      conditions: [{ field: 'service', op: 'eq', value: 'CRO Redesign' }],
      actions: [
        { type: 'tag', tag: 'cro-high-ticket' },
        { type: 'assign', assignee: 'cro-lead@northstar.agency' }
      ]
    },
    { actor: 'seed' }
  );

  createWorkflowRule(
    state,
    {
      formId: supportForm.id,
      name: 'Critical Outage Escalation',
      priority: 1,
      logic: 'any',
      conditions: [
        { field: 'severity', op: 'eq', value: 'critical' },
        { field: 'subject', op: 'contains', value: 'outage' }
      ],
      actions: [
        { type: 'tag', tag: 'sev1-urgent' },
        { type: 'assign', assignee: 'oncall-sre@acmecloud.io', status: 'contacted' }
      ]
    },
    { actor: 'seed' }
  );

  // Seed realistic encrypted submissions (clean + qualified + won + quarantined spam)
  const now = Date.now();
  const s1 = ingestSubmission(
    state,
    demoForm,
    {
      full_name: 'Elena Rostova',
      email: 'elena.rostova@finscale.io',
      phone: '+1 415 555 0142',
      company: 'FinScale Payments',
      budget: 65000,
      plan_interest: 'Enterprise',
      message: 'Need self-hosted SOC2 compliant deployment for 45 seats.',
      utm_source: 'linkedin',
      utm_campaign: 'q4-enterprise-selfhost'
    },
    { masterSecret, ip: '203.0.113.10', nowMs: now - 3600_000 * 18 }
  );
  updateSubmissionCrm(state, s1.submission.id, { status: 'won', note: 'Signed annual Pro Self-Hosted contract.' }, { actor: 'seed' });

  ingestSubmission(
    state,
    demoForm,
    {
      full_name: 'Marcus Chen',
      email: 'm.chen@orbitlogistics.com',
      phone: '+65 9123 4567',
      company: 'Orbit Logistics',
      budget: 32000,
      plan_interest: 'Enterprise',
      message: 'Evaluating regional APAC data residency options.',
      utm_source: 'google',
      utm_campaign: 'brand-search'
    },
    { masterSecret, ip: '203.0.113.22', nowMs: now - 3600_000 * 6 }
  );

  ingestSubmission(
    state,
    agencyForm,
    {
      full_name: 'Linh Nguyen',
      email: 'linh@saigoncraft.vn',
      website: 'https://saigoncraft.vn',
      service: 'CRO Redesign',
      notes: 'Looking to lift checkout conversion from 1.8% to 3.2%.',
      utm_source: 'newsletter',
      utm_campaign: 'cro-teardown'
    },
    { masterSecret, ip: '203.0.113.33', nowMs: now - 3600_000 * 4 }
  );

  // Quarantined disposable-email + spam phrase submission
  ingestSubmission(
    state,
    agencyForm,
    {
      full_name: 'Promo Bot',
      email: 'blast99@mailinator.com',
      website: 'https://spam-offer.example',
      service: 'SEO Audit',
      notes: 'Buy cheap viagra and seo backlinks package today! https://a.ex https://b.ex https://c.ex https://d.ex',
      _gotcha: 'bot-filled-secret-trap'
    },
    { masterSecret, ip: '198.51.100.77', nowMs: now - 3600_000 * 2 }
  );

  ingestSubmission(
    state,
    supportForm,
    {
      email: 'ops@kestrelbank.eu',
      severity: 'critical',
      subject: 'Webhook relay outage in EU-West',
      details: 'Primary delivery worker returned 502 for 3 minutes.'
    },
    { masterSecret, ip: '203.0.113.55', nowMs: now - 1800_000 }
  );

  appendAuditEntry(state, {
    action: 'system.seeded',
    actor: 'seed',
    details: { forms: state.forms.length, submissions: state.submissions.length, rules: state.workflowRules.length }
  });

  return state;
}
