'use strict';

const { randomId, hashPin, generateApiKey } = require('./security');
const { createBlueprint } = require('./blueprint-engine');
const { createImportSession, commitImportSession } = require('./commit-engine');
const { requestWaiver } = require('./waiver-engine');
const { issuePostureCertificate } = require('./radar-engine');

function seedDemoWorkspace(store) {
  if ((store.state.blueprints || []).length > 0) {
    return { seeded: false };
  }

  const demoKeys = {};
  const adminKey = generateApiKey('admin', 'Demo Workspace Admin', { createdBy: 'seed' });
  const engKey = generateApiKey('import_engineer', 'Demo Import Engineer', { createdBy: 'seed' });
  const opsKey = generateApiKey('onboarding_ops', 'Demo Onboarding Ops', { createdBy: 'seed' });
  const govKey = generateApiKey('data_governance', 'Demo Data Governance Officer', { createdBy: 'seed' });
  const appKey = generateApiKey('app_runtime', 'Demo SaaS App Runtime', { createdBy: 'seed' });
  const obsKey = generateApiKey('observer', 'Demo Read-Only Observer', { createdBy: 'seed' });

  store.state.apiKeys.push(
    adminKey.record,
    engKey.record,
    opsKey.record,
    govKey.record,
    appKey.record,
    obsKey.record
  );
  demoKeys.admin = adminKey.rawKey;
  demoKeys.import_engineer = engKey.rawKey;
  demoKeys.onboarding_ops = opsKey.rawKey;
  demoKeys.data_governance = govKey.rawKey;
  demoKeys.app_runtime = appKey.rawKey;
  demoKeys.observer = obsKey.rawKey;

  // 1. Blueprint: CRM Contacts
  createBlueprint(store, {
    blueprintKey: 'crm_contacts',
    name: 'CRM Customer Contacts',
    domain: 'crm',
    description: 'Standard B2B SaaS customer contact onboarding schema with email deduplication and E.164 phone normalization.',
    maxErrorRatePct: 25,
    allowPartialCommit: true,
    requireGovernanceOverRows: 500,
    internalNotes: 'INTERNAL_SQL_TARGET: crm_prod.contacts_v2 (do not expose to portal)',
    columns: [
      { key: 'email', label: 'Work Email', aliases: ['email address', 'e-mail', 'contact_email', 'mail'], type: 'email', required: true, unique: true, pii: true, transforms: ['trim', 'lowercase', 'strip_formula_prefix'] },
      { key: 'full_name', label: 'Full Name', aliases: ['name', 'contact name', 'customer_name'], type: 'string', required: true, pii: true, minLength: 2, transforms: ['trim', 'collapse_whitespace', 'strip_formula_prefix'] },
      { key: 'company', label: 'Company Name', aliases: ['organization', 'account', 'org_name'], type: 'string', required: true, transforms: ['trim', 'collapse_whitespace', 'strip_formula_prefix'] },
      { key: 'phone', label: 'Phone Number', aliases: ['mobile', 'tel', 'phone_number'], type: 'phone_e164', required: false, pii: true, transforms: ['trim', 'normalize_phone', 'strip_formula_prefix'] },
      { key: 'lifecycle_stage', label: 'Lifecycle Stage', aliases: ['stage', 'status', 'lead_status'], type: 'enum', required: true, enumValues: ['lead', 'mql', 'sql', 'customer', 'churned'], defaultValue: 'lead', transforms: ['trim', 'lowercase', 'strip_formula_prefix'] },
      { key: 'annual_revenue_cents', label: 'Annual Revenue', aliases: ['arr', 'revenue', 'annual_value'], type: 'currency_cents', required: false, min: 0, transforms: ['trim', 'strip_formula_prefix'] },
    ],
  }, 'seed');

  // 2. Blueprint: SaaS Invoices
  createBlueprint(store, {
    blueprintKey: 'saas_invoices',
    name: 'B2B Historical Invoices Ledger',
    domain: 'billing',
    description: 'Historical invoice migration blueprint with strict integer-cent currency conversion and ISO date validation.',
    maxErrorRatePct: 10,
    allowPartialCommit: false,
    requireGovernanceOverRows: 3,
    internalNotes: 'INTERNAL_LEDGER_BUCKET: billing_ledger_us_east_1',
    uniqueKeys: [['invoice_number', 'customer_code']],
    columns: [
      { key: 'invoice_number', label: 'Invoice Number', aliases: ['inv_no', 'invoice_id', 'number'], type: 'string', required: true, transforms: ['trim', 'uppercase', 'strip_formula_prefix'] },
      { key: 'customer_code', label: 'Customer Code', aliases: ['account_id', 'client_id', 'cust_code'], type: 'string', required: true, transforms: ['trim', 'uppercase', 'strip_formula_prefix'] },
      { key: 'issued_date', label: 'Issued Date', aliases: ['invoice_date', 'date', 'created_date'], type: 'date_iso', required: true, transforms: ['trim', 'parse_date_iso', 'strip_formula_prefix'] },
      { key: 'amount_cents', label: 'Total Amount', aliases: ['amount', 'total', 'invoice_total'], type: 'currency_cents', required: true, min: 0, transforms: ['trim', 'strip_formula_prefix'] },
      { key: 'paid', label: 'Is Paid', aliases: ['paid_flag', 'settled'], type: 'boolean', required: true, defaultValue: false, transforms: ['trim', 'boolean_coerce'] },
    ],
  }, 'seed');

  // 3. Blueprint: Employee Directory
  createBlueprint(store, {
    blueprintKey: 'employee_directory',
    name: 'HRIS Employee Roster',
    domain: 'hr',
    description: 'Enterprise HRIS employee import schema with department enum and start date validation.',
    maxErrorRatePct: 15,
    allowPartialCommit: true,
    requireGovernanceOverRows: 250,
    internalNotes: 'INTERNAL_HRIS_SYNC_ROLE: hr_prod_writer',
    columns: [
      { key: 'employee_id', label: 'Employee ID', aliases: ['emp_id', 'badge_id', 'staff_id'], type: 'string', required: true, unique: true, transforms: ['trim', 'uppercase', 'strip_formula_prefix'] },
      { key: 'work_email', label: 'Work Email', aliases: ['email', 'corp_email'], type: 'email', required: true, unique: true, pii: true, transforms: ['trim', 'lowercase', 'strip_formula_prefix'] },
      { key: 'department', label: 'Department', aliases: ['dept', 'team'], type: 'enum', required: true, enumValues: ['engineering', 'sales', 'finance', 'operations', 'security'], transforms: ['trim', 'lowercase', 'strip_formula_prefix'] },
      { key: 'start_date', label: 'Start Date', aliases: ['hire_date', 'joined'], type: 'date_iso', required: true, transforms: ['trim', 'parse_date_iso', 'strip_formula_prefix'] },
    ],
  }, 'seed');

  // Demo Session 1: Clean CRM Contacts -> Committed (IFCM1)
  const s1 = createImportSession(store, {
    blueprintKey: 'crm_contacts',
    customerId: 'cust_acme_corp',
    customerName: 'Acme Corp',
    sourceFilename: 'acme_q4_contacts.csv',
    content: [
      'Email Address,Contact Name,Organization,Mobile,Stage,ARR',
      'alice@acme.example,  Alice   Nguyen ,Acme Corp,(415) 555-0101,Customer,"$48,000.00"',
      'bob@acme.example,Bob Tran,Acme Corp,+14155550102,SQL,"$24,500.50"',
      'carol@acme.example,Carol Patel,Acme Corp,415-555-0103,MQL,"$12,000.00"',
    ].join('\n'),
    notes: 'Q4 initial CRM contact onboarding for Acme Corp',
    internalNotes: 'INTERNAL_OPS_TICKET: ONB-4102 — verify Salesforce sync lag',
  }, 'seed');

  if (s1.ok) {
    commitImportSession(store, s1.session.id, { idempotencyKey: 'seed-acme-q4-commit' }, 'seed');
  }

  // Demo Session 2: CRM Contacts with 2 quarantined rows ready for interactive repair
  createImportSession(store, {
    blueprintKey: 'crm_contacts',
    customerId: 'cust_acme_corp',
    customerName: 'Acme Corp',
    sourceFilename: 'acme_emea_contacts_dirty.csv',
    content: [
      'mail,Full Name,Account,tel,lead_status,revenue',
      'david@acme-eu.example,David Mueller,Acme EMEA,+442079460958,customer,"$32,000.00"',
      'not-an-email,Elena Rossi,Acme EMEA,+390655501234,invalid_stage,"$15,000.00"',
      'david@acme-eu.example,David Duplicate,Acme EMEA,+442079460959,lead,"$5,000.00"',
      'farah@acme-eu.example,Farah Haddad,Acme EMEA,+33142685300,sql,"$19,200.00"',
    ].join('\n'),
    notes: 'EMEA partner export containing 2 validation issues for repair demo',
    internalNotes: 'INTERNAL_CSM_NOTE: Customer expects white-glove cleanup before Friday',
  }, 'seed');

  // Demo Session 3: High-volume SaaS Invoices exceeding requireGovernanceOverRows (3) with pending waiver
  const s3 = createImportSession(store, {
    blueprintKey: 'saas_invoices',
    customerId: 'cust_globex',
    customerName: 'Globex Financial',
    sourceFilename: 'globex_2026_invoices.csv',
    content: [
      'inv_no,account_id,invoice_date,total,settled',
      'INV-2026-001,GLX-01,01/15/2026,"$1,200.00",yes',
      'INV-2026-002,GLX-01,02/15/2026,"$1,200.00",yes',
      'INV-2026-003,GLX-02,03/15/2026,"$2,450.75",true',
      'INV-2026-004,GLX-03,04/15/2026,"$950.00",no',
    ].join('\n'),
    notes: 'Historical invoice migration requiring governance sign-off (>3 rows)',
    internalNotes: 'INTERNAL_FINANCE_FLAG: Verify tax-inclusive totals with Globex CFO',
  }, 'seed');

  if (s3.ok) {
    requestWaiver(store, {
      sessionId: s3.session.id,
      waiverType: 'governance_threshold',
      reason: 'Approved historical Q1-Q2 invoice backfill for Globex onboarding',
      expiresInHours: 48,
    }, engKey.record);
  }

  // Demo Zero-Leakage Customer Import Portal (PIN: 5721)
  store.state.portalShares.push({
    id: randomId('prt', 8),
    slug: 'acme-crm-onboarding',
    customerId: 'cust_acme_corp',
    customerName: 'Acme Corp',
    allowedBlueprints: ['crm_contacts'],
    pinHash: hashPin('5721'),
    active: true,
    createdAt: new Date().toISOString(),
    createdBy: 'seed',
  });

  issuePostureCertificate(store, 'seed');
  store.save();

  return { seeded: true, demoKeys, demoPortalSlug: 'acme-crm-onboarding', demoPortalPin: '5721' };
}

module.exports = { seedDemoWorkspace };
