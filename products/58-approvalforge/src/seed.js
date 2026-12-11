'use strict';

const {
  randomId,
  generateApiKey,
  hashPin,
  normalizeSlug,
} = require('./security');
const { createDoaPolicy } = require('./policy-engine');
const { createBudget } = require('./budget-engine');
const { createRequisition, decideApprovalStep } = require('./workflow-engine');
const { recordGoodsReceipt, submitVendorInvoice } = require('./matching-engine');
const { storeVaultArtifact } = require('./vault-engine');
const { issuePostureCertificate } = require('./radar-engine');

function seedDemoWorkspace(store) {
  if (store.loadedFromDisk && store.state.doaPolicies.length > 0) {
    return { seeded: false, keys: null };
  }

  const demoKeys = {};
  const roleSeeds = [
    { role: 'admin', label: 'Demo Admin Key' },
    { role: 'cfo', label: 'Demo CFO Key' },
    { role: 'procurement', label: 'Demo Procurement Ops Key' },
    { role: 'approver', label: 'Demo VP Approver Key' },
    { role: 'erp_runtime', label: 'Demo ERP Payment Gate Key' },
    { role: 'observer', label: 'Demo Audit Observer Key' },
  ];

  for (const rs of roleSeeds) {
    const { rawKey, keyRecord } = generateApiKey({ role: rs.role, label: rs.label, createdBy: 'seed' });
    store.state.apiKeys.push(keyRecord);
    demoKeys[rs.role] = rawKey;
  }

  // 2 DoA Policies
  createDoaPolicy(store, {
    policyKey: 'standard_saas_procurement',
    name: 'Standard B2B SaaS & Ops Procurement DoA',
    description: 'Three-tier Delegation of Authority for software, consulting, and operational purchases.',
    departments: ['*'],
    categories: ['*'],
    highRiskVendorExtraTier: true,
    requireGoodsReceipt: true,
    priceTolerancePct: 2.0,
    amountToleranceCents: 2500,
    tiers: [
      { tierName: 'Department Manager Approval', minAmountCents: 0, role: 'approver', quorum: 1, approverEmail: 'manager@company.io', slaHours: 24 },
      { tierName: 'Procurement Desk Review', minAmountCents: 500000, role: 'procurement', quorum: 1, approverEmail: 'procurement@company.io', slaHours: 24 },
      { tierName: 'CFO Executive Sign-Off', minAmountCents: 2500000, role: 'cfo', quorum: 1, approverEmail: 'cfo@company.io', slaHours: 48 },
    ],
  }, 'seed');

  createDoaPolicy(store, {
    policyKey: 'security_infra_procurement',
    name: 'Cloud & Security Infrastructure DoA',
    description: 'Strict two-tier approval for cloud infrastructure and security vendors with 1.5% tolerance.',
    departments: ['engineering'],
    categories: ['cloud_infra', 'security'],
    highRiskVendorExtraTier: true,
    requireGoodsReceipt: true,
    priceTolerancePct: 1.5,
    amountToleranceCents: 1500,
    tiers: [
      { tierName: 'VP Engineering Approval', minAmountCents: 0, role: 'approver', quorum: 1, approverEmail: 'vpeng@company.io', slaHours: 16 },
      { tierName: 'CFO Cloud Spend Sign-Off', minAmountCents: 1500000, role: 'cfo', quorum: 1, approverEmail: 'cfo@company.io', slaHours: 24 },
    ],
  }, 'seed');

  // 3 Department Budgets
  createBudget(store, {
    department: 'engineering',
    costCenter: 'CC-ENG-100',
    fiscalPeriod: 'FY2026-Q4',
    ownerEmail: 'vpeng@company.io',
    allocatedCents: 25000000, // $250,000
    warningThresholdPct: 85,
  }, 'seed');

  createBudget(store, {
    department: 'marketing',
    costCenter: 'CC-MKT-200',
    fiscalPeriod: 'FY2026-Q4',
    ownerEmail: 'cmo@company.io',
    allocatedCents: 12000000, // $120,000
    warningThresholdPct: 80,
  }, 'seed');

  createBudget(store, {
    department: 'operations',
    costCenter: 'CC-OPS-300',
    fiscalPeriod: 'FY2026-Q4',
    ownerEmail: 'coo@company.io',
    allocatedCents: 8000000, // $80,000
    warningThresholdPct: 85,
  }, 'seed');

  // Requisition #1 -> Fully approved -> PO issued (AFPO1) -> Goods Receipt -> Clean 3-Way Match (AFMT1)
  const req1 = createRequisition(store, {
    title: 'Acme Cloud Production Cluster Renewal (Q4)',
    department: 'engineering',
    costCenter: 'CC-ENG-100',
    fiscalPeriod: 'FY2026-Q4',
    category: 'cloud_infra',
    vendorId: 'vnd_acme_cloud',
    vendorName: 'Acme Cloud Hosting Inc.',
    vendorRiskTier: 'low',
    requesterEmail: 'sre.lead@company.io',
    notes: 'Annual reserved compute commitment for EU-West production cluster.',
    internalNotes: 'Negotiated 14% volume discount off list price; internal margin target 78%.',
    lineItems: [
      { sku: 'ACME-GPU-NODE', description: 'Dedicated Bare-Metal Compute Nodes', qty: 4, unitPriceCents: 300000 },
    ],
  }, 'sre.lead@company.io');

  if (req1.ok) {
    const step1 = decideApprovalStep(store, req1.requisition.id, {
      decision: 'approve',
      approverEmail: 'vpeng@company.io',
      comment: 'Verified reserved capacity forecast.',
    }, { id: 'seed_apr', label: 'VP Engineering', role: 'approver' });

    if (step1.ok && step1.purchaseOrder) {
      const poNum = step1.purchaseOrder.poNumber;
      recordGoodsReceipt(store, {
        poNumber: poNum,
        deliveryReference: 'PROVISION-EU-WEST-001',
        receivedBy: 'infra.ops@company.io',
        lineItems: [{ sku: 'ACME-GPU-NODE', receivedQty: 4 }],
      }, 'infra.ops@company.io');

      submitVendorInvoice(store, {
        poNumber: poNum,
        vendorId: 'vnd_acme_cloud',
        invoiceNumber: 'ACME-2026-9001',
        lineItems: [{ sku: 'ACME-GPU-NODE', description: 'Dedicated Bare-Metal Compute Nodes', qty: 4, unitPriceCents: 300000 }],
        taxCents: 0,
      }, 'billing@acmecloud.io');
    }
  }

  // Requisition #2 -> Approved PO + GRN + Invoice with 8% Price Variance -> variance_hold
  const req2 = createRequisition(store, {
    title: 'Northstar Demand-Gen Campaign Retainer',
    department: 'marketing',
    costCenter: 'CC-MKT-200',
    fiscalPeriod: 'FY2026-Q4',
    category: 'marketing_agency',
    vendorId: 'vnd_northstar',
    vendorName: 'Northstar Growth Partners LLC',
    vendorRiskTier: 'low',
    requesterEmail: 'growth@company.io',
    notes: 'Q4 paid search and webinar execution.',
    internalNotes: 'Agency ceiling rate strictly capped at $4,000/sprint.',
    lineItems: [
      { sku: 'NS-SPRINT', description: 'Demand-Gen Campaign Sprint', qty: 2, unitPriceCents: 400000 },
    ],
  }, 'growth@company.io');

  if (req2.ok) {
    decideApprovalStep(store, req2.requisition.id, {
      decision: 'approve',
      approverEmail: 'manager@company.io',
      comment: 'Approved marketing budget.',
    }, { id: 'seed_mgr', label: 'Marketing Manager', role: 'approver' });

    const step2 = decideApprovalStep(store, req2.requisition.id, {
      decision: 'approve',
      approverEmail: 'procurement@company.io',
      comment: 'MSA rate card verified.',
    }, { id: 'seed_prc', label: 'Procurement Lead', role: 'procurement' });

    if (step2.ok && step2.purchaseOrder) {
      const poNum = step2.purchaseOrder.poNumber;
      recordGoodsReceipt(store, {
        poNumber: poNum,
        deliveryReference: 'SPRINT-DELIVERABLES-Q4',
        receivedBy: 'marketing.ops@company.io',
        lineItems: [{ sku: 'NS-SPRINT', receivedQty: 2 }],
      }, 'marketing.ops@company.io');

      submitVendorInvoice(store, {
        poNumber: poNum,
        vendorId: 'vnd_northstar',
        invoiceNumber: 'NS-INV-4420',
        lineItems: [{ sku: 'NS-SPRINT', description: 'Demand-Gen Campaign Sprint', qty: 2, unitPriceCents: 440000 }],
        taxCents: 0,
      }, 'ar@northstar.agency');
    }
  }

  // Requisition #3 -> Pending multi-tier approval ($32,000 -> requires approver + procurement + CFO)
  createRequisition(store, {
    title: 'Annual Enterprise Security Audit & SOC2 PenTest',
    department: 'operations',
    costCenter: 'CC-OPS-300',
    fiscalPeriod: 'FY2026-Q4',
    category: 'compliance',
    vendorId: 'vnd_sentinel_sec',
    vendorName: 'Sentinel Assurance LLP',
    vendorRiskTier: 'high',
    requesterEmail: 'security.lead@company.io',
    notes: 'Type II audit plus external grey-box penetration test.',
    internalNotes: 'Board audit committee requested completion before Dec 31.',
    lineItems: [
      { sku: 'SENT-SOC2-T2', description: 'SOC2 Type II Examination & Report', qty: 1, unitPriceCents: 2200000 },
      { sku: 'SENT-PENTEST', description: 'External Grey-Box Penetration Test', qty: 1, unitPriceCents: 1000000 },
    ],
  }, 'security.lead@company.io');

  // Seed Encrypted Vendor Compliance Vault Artifact (W-9 & ACH Routing)
  storeVaultArtifact(store, {
    vendorId: 'vnd_acme_cloud',
    category: 'vendor_tax_w9',
    title: 'Acme Cloud Hosting W-9 & Verified ACH Wire Instructions',
    payload: {
      legalEntity: 'Acme Cloud Hosting Inc.',
      ein: '84-2938471',
      bankRouting: '021000021',
      accountLast4: '8842',
      verifiedCallBackBy: 'treasury@company.io',
    },
  }, 'seed');

  // Seed Zero-Leakage Vendor Portal (Demo PIN: 5824)
  store.state.portals.push({
    id: randomId('prt', 6),
    slug: normalizeSlug('acme-cloud-vendor'),
    vendorId: 'vnd_acme_cloud',
    vendorName: 'Acme Cloud Hosting Inc.',
    pinHash: hashPin('5824'),
    active: true,
    createdAt: new Date().toISOString(),
    createdBy: 'seed',
  });

  // Initial AFPS1 Posture Certificate
  issuePostureCertificate(store, 'seed');
  store.save();

  return { seeded: true, keys: demoKeys };
}

module.exports = {
  seedDemoWorkspace,
};
