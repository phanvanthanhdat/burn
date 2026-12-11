import { generateEd25519Keypair, createKeyRecord, appendAuditEntry } from './security.js';
import { createTemplate } from './template-engine.js';
import { createEnvelope, submitSignerSignature } from './envelope-engine.js';

export function createInitialState(masterSecret, { seedDemo = true } = {}) {
  const initialKey = createKeyRecord(generateEd25519Keypair('svk_primary_01'), masterSecret);

  const state = {
    version: 1,
    createdAt: new Date().toISOString(),
    signingKeys: [initialKey],
    apiTokens: [],
    revokedPortalJtis: {},
    templates: [],
    envelopes: [],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: []
  };

  appendAuditEntry(state, {
    action: 'system.initialized',
    actor: 'system',
    targetId: initialKey.keyId,
    details: { alg: 'Ed25519', fingerprint: initialKey.fingerprint }
  });

  if (!seedDemo) return state;

  // Template 1: Mutual Non-Disclosure Agreement (Sequential 2-Signer)
  const ndaTpl = createTemplate(
    state,
    {
      id: 'tpl_mutual_nda',
      name: 'Mutual Non-Disclosure Agreement (NDA)',
      category: 'legal',
      description: 'Standard bilateral confidentiality agreement for SaaS evaluations, agency pitches, and partner discussions.',
      routingMode: 'sequential',
      defaultExpiryDays: 14,
      body: [
        '# MUTUAL NON-DISCLOSURE AGREEMENT',
        '',
        'This Mutual Non-Disclosure Agreement ("Agreement") is entered into as of **{{effective_date | date}}** by and between **{{disclosing_party}}** ("Party A") and **{{receiving_party}}** ("Party B").',
        '',
        '## 1. Purpose',
        'The parties wish to explore a business opportunity regarding **{{purpose | default:"Commercial Software Evaluation"}}** and may disclose confidential technical and commercial information.',
        '',
        '## 2. Confidentiality Term',
        'Each party agrees to hold Confidential Information in strict confidence for **{{term_years | default:"3"}} years** from the Effective Date.',
        '',
        '{{#if include_non_solicit}}## 3. Mutual Non-Solicitation',
        'For twelve (12) months following the Effective Date, neither party shall directly solicit key technical personnel of the other party.{{/if}}',
        '',
        '## 4. Governing Law',
        'This Agreement is governed by the laws of **{{jurisdiction | default:"Delaware, USA"}}**.'
      ].join('\n'),
      signerRoles: [
        { role: 'party_a', label: 'Party A (Sender Authorized Signer)', routingOrder: 1, recipientType: 'signer' },
        { role: 'party_b', label: 'Party B (Counterparty Signer)', routingOrder: 2, recipientType: 'signer' }
      ],
      fields: [
        { key: 'party_a_title', label: 'Party A Title', type: 'title', role: 'party_a', required: true },
        { key: 'party_a_sig', label: 'Party A Signature', type: 'signature', role: 'party_a', required: true },
        { key: 'party_b_title', label: 'Party B Title', type: 'title', role: 'party_b', required: true },
        { key: 'party_b_company', label: 'Party B Legal Entity', type: 'company', role: 'party_b', required: true },
        { key: 'party_b_sig', label: 'Party B Signature', type: 'signature', role: 'party_b', required: true }
      ]
    },
    'seed'
  );

  // Template 2: SaaS Master Services Agreement (MSA + Order Form)
  const msaTpl = createTemplate(
    state,
    {
      id: 'tpl_saas_msa',
      name: 'SaaS Master Services Agreement & Order Form',
      category: 'sales',
      description: 'Annual B2B SaaS subscription order form with SLA commitment, billing schedule, and executive countersignature.',
      routingMode: 'sequential',
      defaultExpiryDays: 21,
      body: [
        '# SAAS MASTER SERVICES AGREEMENT & ORDER FORM',
        '',
        'Effective Date: **{{effective_date | date}}**',
        'Customer Legal Name: **{{customer_name}}**',
        'Subscription Plan: **{{plan_tier | upper}}**',
        'Annual Contract Value: **{{acv_usd | currency:USD}}**',
        '',
        '## 1. Service Scope & SLA',
        'Provider grants Customer a non-exclusive license to deploy and operate the software under a **{{sla_target | default:"99.9%"}}** uptime SLA.',
        '',
        '## 2. Payment Terms',
        'Invoices are due Net **{{payment_terms_days | default:"30"}}** days from issuance.',
        '',
        '{{#if self_hosted_license}}## 3. Self-Hosted Pro Deployment Grant',
        'Includes full offline Ed25519 license keys and single-container deployment rights within Customer VPC.{{/if}}'
      ].join('\n'),
      signerRoles: [
        { role: 'customer', label: 'Customer Authorized Signatory', routingOrder: 1, recipientType: 'signer' },
        { role: 'vendor', label: 'Vendor Executive Countersigner', routingOrder: 2, recipientType: 'signer' },
        { role: 'legal_cc', label: 'Legal Operations Archive', routingOrder: 3, recipientType: 'cc' }
      ],
      fields: [
        { key: 'customer_po', label: 'Purchase Order # (Optional)', type: 'text', role: 'customer', required: false },
        { key: 'customer_title', label: 'Title', type: 'title', role: 'customer', required: true },
        { key: 'customer_accept_dpa', label: 'Accept Data Processing Addendum (DPA)', type: 'checkbox', role: 'customer', required: true },
        { key: 'customer_sig', label: 'Customer Signature', type: 'signature', role: 'customer', required: true },
        { key: 'vendor_title', label: 'Vendor Title', type: 'title', role: 'vendor', required: true },
        { key: 'vendor_sig', label: 'Vendor Countersignature', type: 'signature', role: 'vendor', required: true }
      ]
    },
    'seed'
  );

  // Template 3: Independent Contractor Agreement (Parallel / Single)
  createTemplate(
    state,
    {
      id: 'tpl_contractor_offer',
      name: 'Independent Contractor Agreement',
      category: 'hr',
      description: 'IP assignment, milestone compensation, and confidentiality agreement for agency contractors.',
      routingMode: 'parallel',
      defaultExpiryDays: 10,
      body: [
        '# INDEPENDENT CONTRACTOR AGREEMENT',
        '',
        'Contractor: **{{contractor_name}}**',
        'Role: **{{role_title}}**',
        'Monthly Retainer: **{{monthly_rate | currency:USD}}**',
        'Start Date: **{{start_date | date}}**',
        '',
        '## 1. Deliverables & IP Assignment',
        'All work product delivered under this engagement constitutes work-made-for-hire and is assigned to Client upon payment.'
      ].join('\n'),
      signerRoles: [
        { role: 'contractor', label: 'Contractor', routingOrder: 1, recipientType: 'signer' },
        { role: 'hiring_manager', label: 'Hiring Manager', routingOrder: 1, recipientType: 'signer' }
      ],
      fields: [
        { key: 'contractor_tax_residency', label: 'Tax Residency Country', type: 'text', role: 'contractor', required: true },
        { key: 'contractor_sig', label: 'Contractor Signature', type: 'signature', role: 'contractor', required: true },
        { key: 'manager_sig', label: 'Hiring Manager Signature', type: 'signature', role: 'hiring_manager', required: true }
      ]
    },
    'seed'
  );

  // Demo Envelope 1: Fully Completed & Ed25519-Sealed NDA
  const env1 = createEnvelope(
    state,
    {
      id: 'env_demo_nda_01',
      templateId: ndaTpl.id,
      title: 'Mutual NDA — Vertex Cloud x Northstar FinTech',
      variables: {
        effective_date: '2026-12-01',
        disclosing_party: 'Vertex Cloud Systems Inc.',
        receiving_party: 'Northstar FinTech Ltd.',
        purpose: 'Enterprise Self-Hosted E-Signature Deployment',
        term_years: '3',
        include_non_solicit: true,
        jurisdiction: 'Delaware, USA'
      },
      signers: [
        { name: 'Elena Rostova', email: 'elena@vertexcloud.io', title: 'VP Operations', company: 'Vertex Cloud Systems Inc.', role: 'party_a', routingOrder: 1 },
        { name: 'Marcus Chen', email: 'marcus@northstarfintech.com', title: 'General Counsel', company: 'Northstar FinTech Ltd.', role: 'party_b', routingOrder: 2 }
      ],
      internalNotes: 'Priority Q4 enterprise pilot deal.'
    },
    { actor: 'seed', masterSecret, autoSend: true }
  );

  submitSignerSignature(
    state,
    env1.envelope.id,
    env1.envelope.signers[0].id,
    {
      consentAccepted: true,
      signature: { mode: 'typed', text: 'Elena Rostova', fontStyle: 'cursive' },
      fieldValues: { party_a_title: 'VP Operations' }
    },
    { masterSecret, ip: '203.0.113.10', userAgent: 'SignVault-Demo/1.0' }
  );

  submitSignerSignature(
    state,
    env1.envelope.id,
    env1.envelope.signers[1].id,
    {
      consentAccepted: true,
      signature: { mode: 'drawn', paths: ['M 24 66 Q 75 18 124 58 T 230 46 Q 275 34 330 62'], width: 420, height: 110 },
      fieldValues: { party_b_title: 'General Counsel', party_b_company: 'Northstar FinTech Ltd.' }
    },
    { masterSecret, ip: '198.51.100.42', userAgent: 'SignVault-Demo/1.0' }
  );

  // Demo Envelope 2: Active In-Progress Sequential MSA waiting for Counterparty
  createEnvelope(
    state,
    {
      id: 'env_demo_msa_02',
      templateId: msaTpl.id,
      title: 'Annual SaaS MSA — Acme Robotics Corp',
      variables: {
        effective_date: '2026-12-04',
        customer_name: 'Acme Robotics Corp',
        plan_tier: 'enterprise_self_hosted',
        acv_usd: 28800,
        sla_target: '99.95%',
        payment_terms_days: '30',
        self_hosted_license: true
      },
      signers: [
        { name: 'Liam Patel', email: 'liam.patel@acmerobotics.io', title: 'CTO', company: 'Acme Robotics Corp', role: 'customer', routingOrder: 1 },
        { name: 'Sophia Nguyen', email: 'sophia@vertexcloud.io', title: 'CEO', company: 'Vertex Cloud Systems Inc.', role: 'vendor', routingOrder: 2 },
        { name: 'Legal Ops', email: 'legal@vertexcloud.io', role: 'legal_cc', recipientType: 'cc', routingOrder: 3 }
      ],
      internalNotes: 'Approved 15% multi-year discount — DO NOT expose in signer portal.'
    },
    { actor: 'seed', masterSecret, autoSend: true }
  );

  return state;
}
