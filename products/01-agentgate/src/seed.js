/**
 * Default workspace policies and realistic B2B AI agent seed scenarios.
 */

export const DEFAULT_POLICIES = [
  {
    id: 'pol_block_destructive_sql',
    name: 'Block Destructive Production SQL',
    description: 'Automatically reject any DROP/TRUNCATE SQL statement in production.',
    enabled: true,
    priority: 100,
    decision: 'AUTO_REJECT',
    sla_minutes: 0,
    conditions: [
      { field: 'environment', op: 'eq', value: 'production' },
      { field: 'payload.query', op: 'regex', value: '(drop\\s+table|truncate\\s+table|delete\\s+from\\s+users\\s*;?$)' }
    ],
    created_at: '2026-12-01T08:00:00.000Z'
  },
  {
    id: 'pol_high_value_refund',
    name: 'Require CFO/Ops Approval for Refunds >= $100',
    description: 'Human review required before AI support agents issue Stripe refunds of $100 or more.',
    enabled: true,
    priority: 90,
    decision: 'REQUIRE_APPROVAL',
    sla_minutes: 30,
    conditions: [
      { field: 'tool_name', op: 'contains', value: 'refund' },
      { field: 'estimated_cost_usd', op: 'gte', value: 100 }
    ],
    created_at: '2026-12-01T08:05:00.000Z'
  },
  {
    id: 'pol_bulk_email',
    name: 'Review Bulk Customer Communications',
    description: 'Require marketing lead sign-off before AI sends email to > 50 recipients.',
    enabled: true,
    priority: 85,
    decision: 'REQUIRE_APPROVAL',
    sla_minutes: 60,
    conditions: [
      { field: 'tool_name', op: 'contains', value: 'email' },
      { field: 'payload.recipient_count', op: 'gt', value: 50 }
    ],
    created_at: '2026-12-01T08:10:00.000Z'
  },
  {
    id: 'pol_low_value_refund_auto',
    name: 'Auto-Approve Small Goodwill Refunds (< $25)',
    description: 'Speed up customer resolution for verified small refunds under $25.',
    enabled: true,
    priority: 70,
    decision: 'AUTO_APPROVE',
    sla_minutes: 0,
    conditions: [
      { field: 'tool_name', op: 'eq', value: 'stripe_issue_refund' },
      { field: 'estimated_cost_usd', op: 'lt', value: 25 }
    ],
    created_at: '2026-12-01T08:15:00.000Z'
  },
  {
    id: 'pol_readonly_auto',
    name: 'Auto-Approve Read-Only Lookup Tools',
    description: 'Allow read-only CRM and knowledge base lookups without human friction.',
    enabled: true,
    priority: 60,
    decision: 'AUTO_APPROVE',
    sla_minutes: 0,
    conditions: [
      { field: 'tool_name', op: 'regex', value: '^(get_|read_|list_|search_)' }
    ],
    created_at: '2026-12-01T08:20:00.000Z'
  }
];

export const SIMULATION_SCENARIOS = [
  {
    agent_id: 'support-agent-v3',
    tool_name: 'stripe_issue_refund',
    environment: 'production',
    estimated_cost_usd: 485,
    summary: 'Issue $485.00 refund to Acme Logistics for duplicate annual seat billing',
    reasoning: 'Customer ticket #88412 provided matching invoice #INV-2026-991 and bank statement screenshot showing double charge.',
    payload: {
      customer_id: 'cus_Q9x82LmN',
      invoice_id: 'INV-2026-991',
      amount_usd: 485,
      currency: 'USD',
      reason: 'duplicate_charge'
    }
  },
  {
    agent_id: 'revops-crm-bot',
    tool_name: 'hubspot_bulk_email_campaign',
    environment: 'production',
    estimated_cost_usd: 120,
    summary: 'Send Q4 renewal discount email to 1,420 enterprise contacts',
    reasoning: 'Automated renewal sequence triggered 30 days before contract expiration with 15% early-bird coupon.',
    payload: {
      segment: 'enterprise_q4_renewals',
      recipient_count: 1420,
      subject: 'Lock in 15% off your 2027 annual plan',
      coupon_code: 'RENEW15'
    }
  },
  {
    agent_id: 'devops-triage-agent',
    tool_name: 'postgres_sql_exec',
    environment: 'production',
    estimated_cost_usd: 0,
    summary: 'Attempted cleanup of staging_sessions table in production DB',
    reasoning: 'Disk usage reached 84%; agent proposed dropping orphaned session table.',
    payload: {
      database: 'prod_core_db',
      query: 'DROP TABLE staging_sessions;'
    }
  },
  {
    agent_id: 'support-agent-v3',
    tool_name: 'stripe_issue_refund',
    environment: 'production',
    estimated_cost_usd: 19,
    summary: 'Issue $19.00 goodwill refund for delayed webhook delivery',
    reasoning: 'Customer experienced 12-minute delay on Pro tier; within automated goodwill policy.',
    payload: {
      customer_id: 'cus_K2p11WzA',
      invoice_id: 'INV-2026-1044',
      amount_usd: 19,
      currency: 'USD',
      reason: 'sla_goodwill'
    }
  },
  {
    agent_id: 'finance-ap-agent',
    tool_name: 'wise_vendor_transfer',
    environment: 'production',
    estimated_cost_usd: 2350,
    summary: 'Initiate $2,350 wire payout to CloudScale Hosting LLC',
    reasoning: 'Matched PO #PO-4410 and PDF invoice attached in ap@company.com inbox.',
    payload: {
      vendor: 'CloudScale Hosting LLC',
      po_number: 'PO-4410',
      amount_usd: 2350,
      destination_iban: 'US89-021000021-884120'
    }
  }
];
