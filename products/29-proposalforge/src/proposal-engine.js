'use strict';

const {
  randomId,
  sha256Hex,
  sanitizeObject,
  hashPin,
  verifyPin,
  signToken,
  signAcceptanceCertificate,
  canonicalJson,
  slugify
} = require('./security');
const { renderTemplateString, VALID_BLOCK_CATEGORIES } = require('./catalog-engine');
const { normalizePricingOptions, evaluateProposalPricing, toBuyerSafePricing } = require('./cpq-engine');
const { summarizeProposalTelemetry } = require('./telemetry-engine');

const VALID_STATUSES = new Set([
  'draft',
  'pending_approval',
  'approved',
  'sent',
  'viewed',
  'accepted',
  'declined',
  'expired',
  'revoked'
]);

function nextProposalNumber(state) {
  const year = new Date().getUTCFullYear();
  const nextSeq = (state.proposals.length || 0) + 101;
  return `PF-${year}-${String(nextSeq).padStart(4, '0')}`;
}

function buildTemplateContext(input, workspace) {
  return {
    workspace: {
      name: workspace.name || 'ProposalForge',
      senderName: workspace.senderName || 'Revenue Team'
    },
    client: {
      company: String(input.clientCompany || '').trim(),
      name: String(input.clientName || '').trim(),
      email: String(input.clientEmail || '').trim()
    },
    deal: {
      title: String(input.title || '').trim(),
      validUntil: String(input.validUntil || '').slice(0, 10)
    },
    rep: {
      name: String(input.ownerName || workspace.senderName || 'Account Executive').trim(),
      email: String(input.ownerEmail || '').trim()
    }
  };
}

function createProposal(state, rawInput, actor = 'sales_rep') {
  const input = sanitizeObject(rawInput || {});
  const template = input.templateId ? state.templates.find((t) => t.id === input.templateId) : null;
  if (input.templateId && !template) {
    throw Object.assign(new Error('Proposal template not found'), { statusCode: 404, code: 'TEMPLATE_NOT_FOUND' });
  }

  const title = String(input.title || (template ? `${template.name} — ${input.clientCompany || 'Prospect'}` : '')).trim();
  const clientCompany = String(input.clientCompany || '').trim();
  const clientName = String(input.clientName || '').trim();
  const clientEmail = String(input.clientEmail || '').trim().toLowerCase();
  if (!title || !clientCompany) {
    throw Object.assign(new Error('Proposal title and clientCompany are required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }

  const validDays = Math.max(1, Math.min(180, Math.floor(Number(input.validDays || (template ? template.validDays : 30)))));
  const validUntil = input.validUntil
    ? new Date(input.validUntil).toISOString()
    : new Date(Date.now() + validDays * 86400 * 1000).toISOString();

  const ctx = buildTemplateContext({ ...input, title, clientCompany, clientName, clientEmail, validUntil }, state.workspace);

  const rawSections = Array.isArray(input.sections) && input.sections.length > 0
    ? input.sections
    : (template ? template.sections : [
        {
          id: 'sec_exec',
          title: 'Executive Summary',
          category: 'executive_summary',
          body: `Prepared exclusively for ${clientCompany}. This proposal outlines scope, deliverables, and interactive pricing options.`
        }
      ]);

  const sections = rawSections.map((s, idx) => ({
    id: String(s.id || `sec_${idx + 1}`),
    title: renderTemplateString(s.title || `Section ${idx + 1}`, ctx),
    category: VALID_BLOCK_CATEGORIES.has(s.category) ? s.category : 'custom',
    body: renderTemplateString(s.body || '', ctx)
  }));

  const rawOptions = Array.isArray(input.pricingOptions) && input.pricingOptions.length > 0
    ? input.pricingOptions
    : (template ? template.pricingOptions : []);

  const pricingOptions = normalizePricingOptions(rawOptions, state.catalog);
  const selectedOptionId = (input.selectedOptionId && pricingOptions.some((o) => o.id === input.selectedOptionId))
    ? input.selectedOptionId
    : (pricingOptions.find((o) => o.recommended) || pricingOptions[0]).id;

  const now = new Date().toISOString();
  const pinCode = input.pin ? String(input.pin).trim() : '';
  const proposal = {
    id: randomId('prop'),
    number: nextProposalNumber(state),
    slug: `${slugify(clientCompany)}-${randomId('d').slice(-5)}`,
    version: 1,
    templateId: template ? template.id : null,
    title,
    clientCompany,
    clientName: clientName || 'Executive Buyer',
    clientEmail,
    ownerName: String(input.ownerName || state.workspace.senderName || 'Account Executive').trim(),
    ownerEmail: String(input.ownerEmail || state.workspace.senderEmail || 'sales@proposalforge.local').trim().toLowerCase(),
    currency: String(input.currency || (template ? template.currency : 'USD')).toUpperCase(),
    contractTermMonths: Math.max(1, Math.min(60, Math.floor(Number(input.contractTermMonths ?? (template ? template.contractTermMonths : 12))))),
    taxBps: Math.max(0, Math.min(5000, Math.round(Number(input.taxBps ?? (template ? template.taxBps : 0))))),
    validUntil,
    status: 'draft',
    sections,
    pricingOptions,
    selectedOptionId,
    termsText: renderTemplateString(input.termsText || (template ? template.termsText : 'Payment due Net 30. Acceptance binds the selected tier and add-ons.'), ctx),
    internalNotes: String(input.internalNotes || '').trim(),
    pinProtected: Boolean(pinCode),
    pinHash: pinCode ? hashPin(pinCode) : null,
    activeTokenJti: null,
    dealRoomToken: null,
    approval: {
      status: 'not_required',
      requestedBy: null,
      requestedAt: null,
      decidedBy: null,
      decidedAt: null,
      notes: null,
      history: []
    },
    comments: [],
    acceptance: null,
    decline: null,
    sentAt: null,
    viewedAt: null,
    acceptedAt: null,
    declinedAt: null,
    createdBy: actor,
    createdAt: now,
    updatedAt: now
  };

  const pricing = evaluateProposalPricing(proposal, state.workspace);
  if (pricing.guardrails.requiresApproval) {
    proposal.approval.status = 'required';
  }

  state.proposals.push(proposal);
  return proposal;
}

function updateProposal(state, proposalId, rawInput, actor = 'sales_rep') {
  const proposal = state.proposals.find((p) => p.id === proposalId);
  if (!proposal) {
    throw Object.assign(new Error('Proposal not found'), { statusCode: 404, code: 'NOT_FOUND' });
  }
  if (['accepted', 'declined'].includes(proposal.status)) {
    throw Object.assign(new Error(`Cannot edit proposal in terminal status: ${proposal.status}`), { statusCode: 409, code: 'PROPOSAL_LOCKED' });
  }

  const input = sanitizeObject(rawInput || {});
  let pricingChanged = false;
  if (input.title !== undefined) proposal.title = String(input.title).trim() || proposal.title;
  if (input.clientCompany !== undefined) proposal.clientCompany = String(input.clientCompany).trim() || proposal.clientCompany;
  if (input.clientName !== undefined) proposal.clientName = String(input.clientName).trim() || proposal.clientName;
  if (input.clientEmail !== undefined) proposal.clientEmail = String(input.clientEmail).trim().toLowerCase();
  if (input.ownerName !== undefined) proposal.ownerName = String(input.ownerName).trim();
  if (input.ownerEmail !== undefined) proposal.ownerEmail = String(input.ownerEmail).trim().toLowerCase();
  if (input.currency !== undefined) proposal.currency = String(input.currency).toUpperCase();
  if (input.contractTermMonths !== undefined) {
    proposal.contractTermMonths = Math.max(1, Math.min(60, Math.floor(Number(input.contractTermMonths))));
    pricingChanged = true;
  }
  if (input.taxBps !== undefined) {
    proposal.taxBps = Math.max(0, Math.min(5000, Math.round(Number(input.taxBps))));
    pricingChanged = true;
  }
  if (input.validUntil !== undefined) {
    proposal.validUntil = new Date(input.validUntil).toISOString();
  }
  if (Array.isArray(input.sections)) {
    proposal.sections = input.sections.map((s, idx) => ({
      id: String(s.id || `sec_${idx + 1}`),
      title: String(s.title || `Section ${idx + 1}`).trim(),
      category: VALID_BLOCK_CATEGORIES.has(s.category) ? s.category : 'custom',
      body: String(s.body || '').trim()
    }));
  }
  if (Array.isArray(input.pricingOptions)) {
    proposal.pricingOptions = normalizePricingOptions(input.pricingOptions, state.catalog);
    if (!proposal.pricingOptions.some((o) => o.id === proposal.selectedOptionId)) {
      proposal.selectedOptionId = proposal.pricingOptions[0].id;
    }
    pricingChanged = true;
  }
  if (input.selectedOptionId !== undefined && proposal.pricingOptions.some((o) => o.id === input.selectedOptionId)) {
    proposal.selectedOptionId = input.selectedOptionId;
    pricingChanged = true;
  }
  if (input.termsText !== undefined) proposal.termsText = String(input.termsText).trim();
  if (input.internalNotes !== undefined) proposal.internalNotes = String(input.internalNotes).trim();
  if (input.pin !== undefined) {
    const pinStr = String(input.pin || '').trim();
    proposal.pinProtected = Boolean(pinStr);
    proposal.pinHash = pinStr ? hashPin(pinStr) : null;
  }

  proposal.version += 1;
  proposal.updatedAt = new Date().toISOString();

  // Re-evaluate margin guardrails; reset approval if pricing changed & violates guardrails
  const evaluated = evaluateProposalPricing(proposal, state.workspace);
  if (pricingChanged && evaluated.guardrails.requiresApproval) {
    proposal.approval.status = 'required';
    if (proposal.status === 'approved') proposal.status = 'draft';
  } else if (!evaluated.guardrails.requiresApproval) {
    proposal.approval.status = 'not_required';
  }

  if (input.supersedeActiveLink && proposal.activeTokenJti) {
    if (!state.revokedJtis.includes(proposal.activeTokenJti)) {
      state.revokedJtis.push(proposal.activeTokenJti);
    }
    proposal.activeTokenJti = null;
    proposal.dealRoomToken = null;
  }

  proposal.lastEditedBy = actor;
  return proposal;
}

function requestDealDeskApproval(state, proposalId, notes = '', actor = 'sales_rep') {
  const proposal = state.proposals.find((p) => p.id === proposalId);
  if (!proposal) {
    throw Object.assign(new Error('Proposal not found'), { statusCode: 404, code: 'NOT_FOUND' });
  }
  if (['accepted', 'declined', 'revoked'].includes(proposal.status)) {
    throw Object.assign(new Error('Cannot request approval for closed proposal'), { statusCode: 409, code: 'PROPOSAL_LOCKED' });
  }
  const now = new Date().toISOString();
  proposal.status = 'pending_approval';
  proposal.approval.status = 'pending';
  proposal.approval.requestedBy = actor;
  proposal.approval.requestedAt = now;
  proposal.approval.notes = String(notes || '').trim();
  proposal.approval.history.push({ action: 'requested', actor, notes: proposal.approval.notes, ts: now });
  proposal.updatedAt = now;
  return proposal;
}

function decideDealDeskApproval(state, proposalId, { approved, notes = '' }, actor = 'admin') {
  const proposal = state.proposals.find((p) => p.id === proposalId);
  if (!proposal) {
    throw Object.assign(new Error('Proposal not found'), { statusCode: 404, code: 'NOT_FOUND' });
  }
  if (['accepted', 'declined'].includes(proposal.status)) {
    throw Object.assign(new Error('Proposal is already finalized'), { statusCode: 409, code: 'PROPOSAL_LOCKED' });
  }
  const now = new Date().toISOString();
  proposal.approval.status = approved ? 'approved' : 'rejected';
  proposal.approval.decidedBy = actor;
  proposal.approval.decidedAt = now;
  proposal.approval.notes = String(notes || '').trim();
  proposal.approval.history.push({ action: approved ? 'approved' : 'rejected', actor, notes: proposal.approval.notes, ts: now });
  proposal.status = approved ? 'approved' : 'draft';
  proposal.updatedAt = now;
  return proposal;
}

function sendProposal(state, proposalId, { ttlDays = 30, pin = undefined } = {}, actor = 'sales_rep') {
  const proposal = state.proposals.find((p) => p.id === proposalId);
  if (!proposal) {
    throw Object.assign(new Error('Proposal not found'), { statusCode: 404, code: 'NOT_FOUND' });
  }
  if (['accepted', 'declined'].includes(proposal.status)) {
    throw Object.assign(new Error(`Cannot send finalized proposal (${proposal.status})`), { statusCode: 409, code: 'PROPOSAL_LOCKED' });
  }

  const evaluated = evaluateProposalPricing(proposal, state.workspace);
  if (evaluated.guardrails.requiresApproval && proposal.approval.status !== 'approved') {
    throw Object.assign(
      new Error('Deal Desk approval required before sending proposal (margin floor or rep discount limit breached)'),
      {
        statusCode: 409,
        code: 'APPROVAL_REQUIRED',
        details: evaluated.guardrails.approvalReasons
      }
    );
  }

  if (pin !== undefined) {
    const pinStr = String(pin || '').trim();
    proposal.pinProtected = Boolean(pinStr);
    proposal.pinHash = pinStr ? hashPin(pinStr) : null;
  }

  if (proposal.activeTokenJti && !state.revokedJtis.includes(proposal.activeTokenJti)) {
    state.revokedJtis.push(proposal.activeTokenJti);
  }

  const ttlSec = Math.max(300, Math.min(180 * 86400, Math.round(Number(ttlDays || 30) * 86400)));
  const signed = signToken(
    {
      proposalId: proposal.id,
      version: proposal.version,
      scope: 'deal_room'
    },
    state.signingSecret,
    ttlSec,
    'PFDR1'
  );

  const now = new Date().toISOString();
  proposal.activeTokenJti = signed.payload.jti;
  proposal.dealRoomToken = signed.token;
  proposal.status = 'sent';
  proposal.sentAt = now;
  proposal.sentBy = actor;
  proposal.updatedAt = now;

  return {
    proposal,
    dealRoomToken: signed.token,
    jti: signed.payload.jti,
    portalPath: `/portal?token=${encodeURIComponent(signed.token)}`
  };
}

function revokeProposal(state, proposalId, reason = '', actor = 'admin') {
  const proposal = state.proposals.find((p) => p.id === proposalId);
  if (!proposal) {
    throw Object.assign(new Error('Proposal not found'), { statusCode: 404, code: 'NOT_FOUND' });
  }
  if (proposal.status === 'accepted') {
    throw Object.assign(new Error('Cannot revoke an already accepted proposal'), { statusCode: 409, code: 'PROPOSAL_LOCKED' });
  }
  if (proposal.activeTokenJti && !state.revokedJtis.includes(proposal.activeTokenJti)) {
    state.revokedJtis.push(proposal.activeTokenJti);
  }
  proposal.activeTokenJti = null;
  proposal.dealRoomToken = null;
  proposal.status = 'revoked';
  proposal.revokedReason = String(reason || '').trim();
  proposal.revokedBy = actor;
  proposal.updatedAt = new Date().toISOString();
  return proposal;
}

function updateBuyerSelection(state, proposal, rawSelection = {}) {
  if (!['sent', 'viewed'].includes(proposal.status)) {
    throw Object.assign(new Error(`Proposal is not open for interactive selection (${proposal.status})`), {
      statusCode: 409,
      code: 'PROPOSAL_NOT_INTERACTIVE'
    });
  }
  if (proposal.validUntil && Date.now() > Date.parse(proposal.validUntil)) {
    proposal.status = 'expired';
    throw Object.assign(new Error('Proposal has expired'), { statusCode: 410, code: 'PROPOSAL_EXPIRED' });
  }

  const input = sanitizeObject(rawSelection);
  if (input.selectedOptionId !== undefined) {
    const opt = proposal.pricingOptions.find((o) => o.id === input.selectedOptionId);
    if (!opt) {
      throw Object.assign(new Error('Invalid pricing option selected'), { statusCode: 400, code: 'INVALID_OPTION' });
    }
    proposal.selectedOptionId = opt.id;
  }

  const activeOpt = proposal.pricingOptions.find((o) => o.id === proposal.selectedOptionId) || proposal.pricingOptions[0];
  if (Array.isArray(input.items) && activeOpt) {
    for (const patch of input.items) {
      if (!patch || !patch.id) continue;
      const item = activeOpt.items.find((li) => li.id === patch.id);
      if (!item) continue;

      // Security: NEVER allow buyer to modify unitPriceCents, unitCostCents, lineDiscountBps, or volumeTiers!
      if (patch.selected !== undefined) {
        if (!item.optional && patch.selected === false) {
          throw Object.assign(new Error(`Required item "${item.name}" cannot be deselected`), {
            statusCode: 400,
            code: 'ITEM_REQUIRED'
          });
        }
        if (item.optional) {
          item.selected = Boolean(patch.selected);
        }
      }
      if (patch.qty !== undefined) {
        const nextQty = Math.floor(Number(patch.qty));
        if (!item.editableQty && nextQty !== item.qty) {
          throw Object.assign(new Error(`Quantity for "${item.name}" is locked`), {
            statusCode: 400,
            code: 'QTY_LOCKED'
          });
        }
        if (!Number.isFinite(nextQty) || nextQty < item.minQty || nextQty > item.maxQty) {
          throw Object.assign(
            new Error(`Quantity for "${item.name}" must be between ${item.minQty} and ${item.maxQty}`),
            { statusCode: 400, code: 'QTY_OUT_OF_RANGE' }
          );
        }
        item.qty = nextQty;
      }
    }
  }

  proposal.updatedAt = new Date().toISOString();
  return proposal;
}

function addProposalComment(proposal, { authorName, authorEmail = '', body, visibility = 'external', sectionId = null }) {
  const text = String(body || '').trim();
  if (!text) {
    throw Object.assign(new Error('Comment body is required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }
  const comment = {
    id: randomId('cmt'),
    authorName: String(authorName || 'Participant').trim(),
    authorEmail: String(authorEmail || '').trim().toLowerCase(),
    body: text,
    visibility: visibility === 'internal' ? 'internal' : 'external',
    sectionId: sectionId ? String(sectionId) : null,
    createdAt: new Date().toISOString()
  };
  proposal.comments.push(comment);
  proposal.updatedAt = comment.createdAt;
  return comment;
}

function acceptProposal(state, proposal, rawAcceptance = {}, reqMeta = {}) {
  if (!['sent', 'viewed'].includes(proposal.status)) {
    throw Object.assign(new Error(`Proposal cannot be accepted in status: ${proposal.status}`), {
      statusCode: 409,
      code: 'PROPOSAL_NOT_ACCEPTABLE'
    });
  }
  if (proposal.validUntil && Date.now() > Date.parse(proposal.validUntil)) {
    proposal.status = 'expired';
    throw Object.assign(new Error('Proposal validity window has expired'), { statusCode: 410, code: 'PROPOSAL_EXPIRED' });
  }

  const input = sanitizeObject(rawAcceptance);
  const signerName = String(input.signerName || '').trim();
  const signerEmail = String(input.signerEmail || '').trim().toLowerCase();
  const signerTitle = String(input.signerTitle || '').trim();
  if (!signerName || !signerEmail || !signerEmail.includes('@')) {
    throw Object.assign(new Error('Valid signerName and signerEmail are required for acceptance'), {
      statusCode: 400,
      code: 'VALIDATION_ERROR'
    });
  }
  if (input.agreedToTerms === false) {
    throw Object.assign(new Error('Buyer must agree to terms to accept proposal'), {
      statusCode: 400,
      code: 'TERMS_NOT_ACCEPTED'
    });
  }

  const evaluated = evaluateProposalPricing(proposal, state.workspace);
  const buyerPricing = toBuyerSafePricing(evaluated);
  const activeSafe = buyerPricing.active;
  const activeKey = state.signingKeys.find((k) => k.status === 'active') || state.signingKeys[0];

  const acceptedAt = new Date().toISOString();
  const proposalDigest = sha256Hex(
    canonicalJson({
      id: proposal.id,
      number: proposal.number,
      version: proposal.version,
      title: proposal.title,
      clientCompany: proposal.clientCompany,
      selectedOption: activeSafe,
      termsText: proposal.termsText
    })
  );

  const claims = {
    certId: randomId('pfc'),
    proposalId: proposal.id,
    proposalNumber: proposal.number,
    proposalVersion: proposal.version,
    proposalTitle: proposal.title,
    issuerWorkspace: state.workspace.name,
    clientCompany: proposal.clientCompany,
    signerName,
    signerEmail,
    signerTitle,
    poNumber: String(input.poNumber || '').trim() || null,
    currency: proposal.currency,
    contractTermMonths: proposal.contractTermMonths,
    selectedOptionId: activeSafe.optionId,
    selectedOptionName: activeSafe.name,
    subtotalTcvCents: activeSafe.subtotalTcvCents,
    taxCents: activeSafe.taxCents,
    grandTotalTcvCents: activeSafe.grandTotalTcvCents,
    acvCents: activeSafe.acvCents,
    mrrCents: activeSafe.mrrCents,
    acceptedItems: activeSafe.items
      .filter((li) => li.included)
      .map((li) => ({
        sku: li.sku,
        name: li.name,
        billingCycle: li.billingCycle,
        qty: li.qty,
        unitPriceCents: li.unitPriceCents,
        effectiveDiscountBps: li.effectiveDiscountBps,
        netContractCents: li.netContractCents
      })),
    proposalDigest,
    ipHash: sha256Hex(reqMeta.ip || 'unknown').slice(0, 16),
    userAgentHash: sha256Hex(reqMeta.userAgent || 'unknown').slice(0, 16),
    acceptedAt
  };

  const cert = signAcceptanceCertificate(claims, activeKey);

  proposal.status = 'accepted';
  proposal.acceptedAt = acceptedAt;
  proposal.updatedAt = acceptedAt;
  proposal.acceptance = {
    signerName,
    signerEmail,
    signerTitle,
    poNumber: claims.poNumber,
    signatureText: String(input.signatureText || signerName).trim(),
    acceptedAt,
    snapshot: activeSafe,
    internalMarginBpsAtAcceptance: evaluated.active ? evaluated.active.marginBps : 0,
    internalCostCentsAtAcceptance: evaluated.active ? evaluated.active.totalCostCents : 0,
    certificate: cert
  };

  return { proposal, certificate: cert };
}

function declineProposal(proposal, rawInput = {}) {
  if (!['sent', 'viewed'].includes(proposal.status)) {
    throw Object.assign(new Error(`Proposal cannot be declined in status: ${proposal.status}`), {
      statusCode: 409,
      code: 'PROPOSAL_NOT_DECLINABLE'
    });
  }
  const input = sanitizeObject(rawInput);
  const now = new Date().toISOString();
  proposal.status = 'declined';
  proposal.declinedAt = now;
  proposal.updatedAt = now;
  proposal.decline = {
    declinedBy: String(input.declinedBy || proposal.clientName || 'Buyer').trim(),
    reason: String(input.reason || 'Not moving forward at this time').trim(),
    declinedAt: now
  };
  return proposal;
}

function runExpirySweep(state, nowMs = Date.now()) {
  const expiredIds = [];
  for (const p of state.proposals) {
    if (['sent', 'viewed'].includes(p.status) && p.validUntil && nowMs > Date.parse(p.validUntil)) {
      p.status = 'expired';
      p.updatedAt = new Date(nowMs).toISOString();
      expiredIds.push(p.id);
    }
  }
  return { checked: state.proposals.length, expiredCount: expiredIds.length, expiredIds };
}

function verifyProposalPin(proposal, pin) {
  if (!proposal.pinProtected) return true;
  return verifyPin(pin, proposal.pinHash);
}

function toAdminProposal(state, proposal) {
  const pricing = evaluateProposalPricing(proposal, state.workspace);
  const telemetry = summarizeProposalTelemetry(state, proposal.id);
  const { pinHash, ...rest } = proposal;
  return {
    ...rest,
    pricing,
    telemetry,
    portalPath: proposal.dealRoomToken ? `/portal?token=${encodeURIComponent(proposal.dealRoomToken)}` : null
  };
}

function toBuyerSafeProposal(state, proposal) {
  const evaluated = evaluateProposalPricing(proposal, state.workspace);
  const safePricing = toBuyerSafePricing(evaluated);
  const safeAcceptance = proposal.acceptance
    ? {
        signerName: proposal.acceptance.signerName,
        signerEmail: proposal.acceptance.signerEmail,
        signerTitle: proposal.acceptance.signerTitle,
        poNumber: proposal.acceptance.poNumber,
        signatureText: proposal.acceptance.signatureText,
        acceptedAt: proposal.acceptance.acceptedAt,
        snapshot: proposal.acceptance.snapshot,
        certificate: proposal.acceptance.certificate
      }
    : null;

  return {
    id: proposal.id,
    number: proposal.number,
    slug: proposal.slug,
    version: proposal.version,
    title: proposal.title,
    clientCompany: proposal.clientCompany,
    clientName: proposal.clientName,
    clientEmail: proposal.clientEmail,
    ownerName: proposal.ownerName,
    ownerEmail: proposal.ownerEmail,
    workspace: {
      name: state.workspace.name,
      brandColor: state.workspace.brandColor,
      tagline: state.workspace.tagline
    },
    currency: proposal.currency,
    contractTermMonths: proposal.contractTermMonths,
    taxBps: proposal.taxBps,
    validUntil: proposal.validUntil,
    status: proposal.status,
    sections: proposal.sections,
    pricing: safePricing,
    termsText: proposal.termsText,
    comments: (proposal.comments || []).filter((c) => c.visibility === 'external'),
    acceptance: safeAcceptance,
    decline: proposal.decline,
    sentAt: proposal.sentAt,
    acceptedAt: proposal.acceptedAt
  };
}

module.exports = {
  VALID_STATUSES,
  createProposal,
  updateProposal,
  requestDealDeskApproval,
  decideDealDeskApproval,
  sendProposal,
  revokeProposal,
  updateBuyerSelection,
  addProposalComment,
  acceptProposal,
  declineProposal,
  runExpirySweep,
  verifyProposalPin,
  toAdminProposal,
  toBuyerSafeProposal
};
