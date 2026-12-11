// ScopeGuard — Atomic JSON Persistence Store & Business Workflow Orchestrator

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { buildInitialState } from './seed.js';
import {
  calculateChangeOrderFinancials,
  analyzeProjectScopeHealth,
  triageScopeRequest,
  addBusinessDays,
  roundMoney
} from './scope-engine.js';
import {
  generatePortalToken,
  verifyPortalToken,
  createApprovalCertificate,
  verifyApprovalCertificate,
  sha256Hex
} from './crypto-portal.js';
import { createAuditEntry, verifyAuditChain, GENESIS_HASH } from './audit-ledger.js';
import { dispatchWebhook } from './webhook-dispatcher.js';

export class ScopeGuardError extends Error {
  constructor(message, statusCode = 400, code = 'BAD_REQUEST') {
    super(message);
    this.statusCode = statusCode;
    this.code = code;
  }
}

export class ScopeGuardStore {
  constructor(filePath) {
    this.filePath = filePath;
    this.state = this._loadOrInitialize();
  }

  _loadOrInitialize() {
    if (fs.existsSync(this.filePath)) {
      const raw = fs.readFileSync(this.filePath, 'utf8');
      return JSON.parse(raw);
    }
    const initial = buildInitialState();
    this.state = initial;
    this._persist();
    return initial;
  }

  _persist() {
    const dir = path.dirname(this.filePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    const tmpPath = `${this.filePath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(this.state, null, 2), 'utf8');
    fs.renameSync(tmpPath, this.filePath);
  }

  _appendAudit(event) {
    const trail = this.state.auditTrail;
    const prevHash = trail.length > 0 ? trail[trail.length - 1].entryHash : GENESIS_HASH;
    const entry = createAuditEntry(prevHash, event);
    trail.push(entry);
    return entry;
  }

  async _emitWebhook(event, payload) {
    const { webhookUrl, webhookSecret } = this.state.settings;
    if (!webhookUrl) return null;
    const delivery = await dispatchWebhook({
      url: webhookUrl,
      secret: webhookSecret,
      event,
      payload
    });
    this.state.webhookDeliveries.unshift(delivery);
    if (this.state.webhookDeliveries.length > 100) {
      this.state.webhookDeliveries = this.state.webhookDeliveries.slice(0, 100);
    }
    this._persist();
    return delivery;
  }

  // ---- SETTINGS ----

  getPublicSettings() {
    const { portalSecret, ...safe } = this.state.settings;
    return {
      ...safe,
      portalSigningConfigured: Boolean(portalSecret)
    };
  }

  updateSettings(patch = {}) {
    const allowed = [
      'agencyName',
      'agencyInitials',
      'agencyEmail',
      'agencyWebsite',
      'brandColor',
      'defaultCurrency',
      'defaultHourlyRate',
      'defaultExpiryDays',
      'defaultTerms',
      'webhookUrl',
      'webhookSecret'
    ];
    for (const key of allowed) {
      if (patch[key] !== undefined) {
        this.state.settings[key] =
          key === 'defaultHourlyRate' || key === 'defaultExpiryDays'
            ? Number(patch[key])
            : String(patch[key]);
      }
    }
    this._appendAudit({
      eventType: 'SETTINGS_UPDATED',
      actorType: 'AGENCY',
      actorName: this.state.settings.agencyName,
      entityType: 'SETTINGS',
      entityId: 'agency_settings',
      summary: 'Updated agency branding, terms, or webhook configuration.'
    });
    this._persist();
    return this.getPublicSettings();
  }

  // ---- PROJECTS ----

  listProjects() {
    return this.state.projects.map((p) => ({
      ...p,
      health: analyzeProjectScopeHealth(p, this.state.changeOrders, this.state.scopeRequests)
    }));
  }

  getProject(id) {
    const project = this.state.projects.find((p) => p.id === id);
    if (!project) {
      throw new ScopeGuardError(`Project not found: ${id}`, 404, 'PROJECT_NOT_FOUND');
    }
    return {
      ...project,
      health: analyzeProjectScopeHealth(project, this.state.changeOrders, this.state.scopeRequests),
      changeOrders: this.state.changeOrders.filter((c) => c.projectId === id),
      scopeRequests: this.state.scopeRequests.filter((r) => r.projectId === id)
    };
  }

  createProject(input = {}) {
    if (!input.name || !input.clientName) {
      throw new ScopeGuardError('Project name and clientName are required.', 400, 'VALIDATION_ERROR');
    }
    this.state.counters.projectSeq += 1;
    const seq = String(this.state.counters.projectSeq).padStart(3, '0');
    const year = new Date().getUTCFullYear();
    const id = `prj_${crypto.randomBytes(4).toString('hex')}`;
    const hourlyRate = Math.max(1, Number(input.hourlyRate ?? this.state.settings.defaultHourlyRate ?? 150));
    const blendedCostRate = Math.max(
      0,
      Number(input.blendedCostRate ?? Math.round(hourlyRate * 0.45))
    );
    const now = new Date().toISOString();

    const project = {
      id,
      code: String(input.code || `SOW-${year}-${seq}`).trim(),
      name: String(input.name).trim(),
      clientName: String(input.clientName).trim(),
      clientContactName: String(input.clientContactName || '').trim(),
      clientContactEmail: String(input.clientContactEmail || '').trim(),
      currency: String(input.currency || this.state.settings.defaultCurrency || 'USD').toUpperCase(),
      contractValue: Math.max(0, Number(input.contractValue || 0)),
      hourlyRate,
      blendedCostRate,
      estimatedHours: Math.max(0, Number(input.estimatedHours || 0)),
      startDate: input.startDate || now.slice(0, 10),
      baselineEndDate: input.baselineEndDate || addBusinessDays(now.slice(0, 10), 40),
      scopeCreepThresholdPct: Math.max(1, Number(input.scopeCreepThresholdPct ?? 10)),
      autoRequireApprovalAbove: Math.max(0, Number(input.autoRequireApprovalAbove ?? 500)),
      includedDeliverables: Array.isArray(input.includedDeliverables)
        ? input.includedDeliverables.map((s) => String(s).trim()).filter(Boolean)
        : [],
      exclusions: Array.isArray(input.exclusions)
        ? input.exclusions.map((s) => String(s).trim()).filter(Boolean)
        : [],
      status: 'ACTIVE',
      createdAt: now,
      updatedAt: now
    };

    this.state.projects.unshift(project);
    this._appendAudit({
      eventType: 'PROJECT_CREATED',
      actorType: 'AGENCY',
      actorName: this.state.settings.agencyName,
      entityType: 'PROJECT',
      entityId: project.id,
      projectId: project.id,
      summary: `Created SOW baseline ${project.code} for ${project.clientName} (${project.currency} ${project.contractValue}).`
    });
    this._persist();
    return this.getProject(project.id);
  }

  updateProject(id, patch = {}) {
    const project = this.state.projects.find((p) => p.id === id);
    if (!project) {
      throw new ScopeGuardError(`Project not found: ${id}`, 404, 'PROJECT_NOT_FOUND');
    }
    const fields = [
      'name',
      'clientName',
      'clientContactName',
      'clientContactEmail',
      'contractValue',
      'hourlyRate',
      'blendedCostRate',
      'estimatedHours',
      'baselineEndDate',
      'scopeCreepThresholdPct',
      'autoRequireApprovalAbove',
      'includedDeliverables',
      'exclusions',
      'status'
    ];
    for (const f of fields) {
      if (patch[f] !== undefined) {
        project[f] = patch[f];
      }
    }
    project.updatedAt = new Date().toISOString();
    this._appendAudit({
      eventType: 'PROJECT_UPDATED',
      actorType: 'AGENCY',
      actorName: this.state.settings.agencyName,
      entityType: 'PROJECT',
      entityId: project.id,
      projectId: project.id,
      summary: `Updated SOW parameters for ${project.code}.`
    });
    this._persist();
    return this.getProject(project.id);
  }

  // ---- SCOPE CREEP REQUESTS & TRIAGE ----

  listRequests(projectId = null) {
    const list = projectId
      ? this.state.scopeRequests.filter((r) => r.projectId === projectId)
      : this.state.scopeRequests;
    return list.map((r) => {
      const p = this.state.projects.find((proj) => proj.id === r.projectId);
      return {
        ...r,
        projectName: p?.name || 'Unknown Project',
        projectCode: p?.code || '',
        currency: p?.currency || 'USD'
      };
    });
  }

  createScopeRequest(input = {}) {
    const project = this.state.projects.find((p) => p.id === input.projectId);
    if (!project) {
      throw new ScopeGuardError('Valid projectId is required.', 400, 'PROJECT_NOT_FOUND');
    }
    if (!input.title) {
      throw new ScopeGuardError('Request title is required.', 400, 'VALIDATION_ERROR');
    }

    this.state.counters.requestSeq += 1;
    const reqObj = {
      id: `req_${this.state.counters.requestSeq}`,
      projectId: project.id,
      title: String(input.title).trim(),
      description: String(input.description || '').trim(),
      requestedBy: String(input.requestedBy || project.clientContactName || 'Client').trim(),
      sourceChannel: String(input.sourceChannel || 'Email').trim(),
      estimatedHours: Math.max(0, Number(input.estimatedHours || 0)),
      status: 'TRIAGED',
      convertedChangeOrderId: null,
      createdAt: new Date().toISOString()
    };

    reqObj.triage = triageScopeRequest(project, reqObj);
    this.state.scopeRequests.unshift(reqObj);

    this._appendAudit({
      eventType: 'REQUEST_LOGGED',
      actorType: 'AGENCY',
      actorName: this.state.settings.agencyName,
      entityType: 'SCOPE_REQUEST',
      entityId: reqObj.id,
      projectId: project.id,
      summary: `Logged & triaged request "${reqObj.title}" -> ${reqObj.triage.classification}.`,
      metadata: {
        classification: reqObj.triage.classification,
        estimatedHours: reqObj.estimatedHours,
        estimatedCost: reqObj.triage.estimatedCost
      }
    });
    this._persist();
    return reqObj;
  }

  convertRequestToChangeOrder(requestId, overrides = {}) {
    const reqObj = this.state.scopeRequests.find((r) => r.id === requestId);
    if (!reqObj) {
      throw new ScopeGuardError(`Scope request not found: ${requestId}`, 404, 'REQUEST_NOT_FOUND');
    }
    if (reqObj.convertedChangeOrderId) {
      throw new ScopeGuardError(
        `Request already converted to Change Order ${reqObj.convertedChangeOrderId}.`,
        409,
        'ALREADY_CONVERTED'
      );
    }

    const project = this.state.projects.find((p) => p.id === reqObj.projectId);
    if (!project) {
      throw new ScopeGuardError('Linked project not found.', 404, 'PROJECT_NOT_FOUND');
    }

    const hours = Math.max(1, Number(overrides.estimatedHours ?? reqObj.estimatedHours ?? 4));
    const impactDays =
      overrides.scheduleImpactDays !== undefined
        ? Number(overrides.scheduleImpactDays)
        : Math.max(1, Math.ceil(hours / 6));

    const co = this.createChangeOrder({
      projectId: project.id,
      title: overrides.title || reqObj.title,
      summary:
        overrides.summary ||
        reqObj.description ||
        `Change order generated from triaged request (${reqObj.triage.classification}).`,
      rationale:
        overrides.rationale ||
        (reqObj.triage.reasons || []).join(' '),
      sourceChannel: reqObj.sourceChannel,
      scheduleImpactDays: impactDays,
      rushLevel: overrides.rushLevel || 'standard',
      discountPct: overrides.discountPct || 0,
      taxPct: overrides.taxPct || 0,
      sourceRequestId: reqObj.id,
      items: overrides.items || [
        {
          title: reqObj.title,
          description: reqObj.description,
          billingType: 'hourly',
          quantity: hours,
          unitRate: project.hourlyRate
        }
      ]
    });

    reqObj.status = 'CONVERTED';
    reqObj.convertedChangeOrderId = co.id;
    this._persist();
    return co;
  }

  // ---- CHANGE ORDERS ----

  listChangeOrders(filters = {}) {
    let list = [...this.state.changeOrders];
    if (filters.projectId) {
      list = list.filter((c) => c.projectId === filters.projectId);
    }
    if (filters.status) {
      list = list.filter((c) => c.status === filters.status);
    }
    return list.map((co) => {
      const p = this.state.projects.find((proj) => proj.id === co.projectId);
      return {
        ...co,
        projectName: p?.name || 'Unknown Project',
        projectCode: p?.code || '',
        clientName: p?.clientName || ''
      };
    });
  }

  getChangeOrder(id) {
    const co = this.state.changeOrders.find((c) => c.id === id);
    if (!co) {
      throw new ScopeGuardError(`Change Order not found: ${id}`, 404, 'CHANGE_ORDER_NOT_FOUND');
    }
    const project = this.state.projects.find((p) => p.id === co.projectId);
    return {
      ...co,
      projectName: project?.name || '',
      projectCode: project?.code || '',
      clientName: project?.clientName || ''
    };
  }

  createChangeOrder(input = {}) {
    const project = this.state.projects.find((p) => p.id === input.projectId);
    if (!project) {
      throw new ScopeGuardError('Valid projectId is required.', 400, 'PROJECT_NOT_FOUND');
    }
    if (!input.title) {
      throw new ScopeGuardError('Change Order title is required.', 400, 'VALIDATION_ERROR');
    }
    const items = Array.isArray(input.items) && input.items.length > 0 ? input.items : null;
    if (!items) {
      throw new ScopeGuardError('At least one scope line item is required.', 400, 'VALIDATION_ERROR');
    }

    this.state.counters.changeOrderSeq += 1;
    const seq = String(this.state.counters.changeOrderSeq).padStart(3, '0');
    const year = new Date().getUTCFullYear();
    const id = `co_${crypto.randomBytes(4).toString('hex')}`;
    const now = new Date().toISOString();

    const financials = calculateChangeOrderFinancials({
      items,
      currency: input.currency || project.currency || 'USD',
      defaultHourlyRate: project.hourlyRate,
      rushLevel: input.rushLevel || 'standard',
      discountPct: input.discountPct || 0,
      taxPct: input.taxPct || 0
    });

    const co = {
      id,
      code: `CO-${year}-${seq}`,
      projectId: project.id,
      version: 1,
      title: String(input.title).trim(),
      summary: String(input.summary || '').trim(),
      rationale: String(input.rationale || '').trim(),
      sourceChannel: String(input.sourceChannel || 'Direct').trim(),
      scheduleImpactDays: Math.max(0, Math.round(Number(input.scheduleImpactDays || 0))),
      rushLevel: financials.rushLevel,
      financials,
      terms: String(input.terms || this.state.settings.defaultTerms || '').trim(),
      status: 'DRAFT',
      createdAt: now,
      sentAt: null,
      viewedAt: null,
      respondedAt: null,
      updatedAt: now,
      portalToken: null,
      activeTokenHash: null,
      portalExpiresAt: null,
      approvalCertificate: null,
      revisionNotes: [],
      sourceRequestId: input.sourceRequestId || null
    };

    this.state.changeOrders.unshift(co);
    this._appendAudit({
      eventType: 'CO_CREATED',
      actorType: 'AGENCY',
      actorName: this.state.settings.agencyName,
      entityType: 'CHANGE_ORDER',
      entityId: co.id,
      projectId: project.id,
      summary: `Created ${co.code} "${co.title}" (${co.financials.currency} ${co.financials.grandTotal}, +${co.scheduleImpactDays}d).`
    });
    this._persist();
    return this.getChangeOrder(co.id);
  }

  updateChangeOrder(id, patch = {}) {
    const co = this.state.changeOrders.find((c) => c.id === id);
    if (!co) {
      throw new ScopeGuardError(`Change Order not found: ${id}`, 404, 'CHANGE_ORDER_NOT_FOUND');
    }
    if (co.status === 'APPROVED') {
      throw new ScopeGuardError(
        'Approved Change Orders are locked and cannot be modified.',
        409,
        'CHANGE_ORDER_LOCKED'
      );
    }

    const project = this.state.projects.find((p) => p.id === co.projectId);
    if (patch.title !== undefined) co.title = String(patch.title).trim();
    if (patch.summary !== undefined) co.summary = String(patch.summary).trim();
    if (patch.rationale !== undefined) co.rationale = String(patch.rationale).trim();
    if (patch.scheduleImpactDays !== undefined) {
      co.scheduleImpactDays = Math.max(0, Math.round(Number(patch.scheduleImpactDays)));
    }
    if (patch.terms !== undefined) co.terms = String(patch.terms).trim();

    if (
      patch.items !== undefined ||
      patch.rushLevel !== undefined ||
      patch.discountPct !== undefined ||
      patch.taxPct !== undefined
    ) {
      const financials = calculateChangeOrderFinancials({
        items: patch.items || co.financials.items,
        currency: co.financials.currency,
        defaultHourlyRate: project?.hourlyRate || 150,
        rushLevel: patch.rushLevel ?? co.rushLevel,
        discountPct: patch.discountPct ?? co.financials.discountPct,
        taxPct: patch.taxPct ?? co.financials.taxPct
      });
      co.financials = financials;
      co.rushLevel = financials.rushLevel;
    }

    co.updatedAt = new Date().toISOString();
    this._appendAudit({
      eventType: 'CO_UPDATED',
      actorType: 'AGENCY',
      actorName: this.state.settings.agencyName,
      entityType: 'CHANGE_ORDER',
      entityId: co.id,
      projectId: co.projectId,
      summary: `Updated ${co.code} v${co.version} (${co.financials.currency} ${co.financials.grandTotal}).`
    });
    this._persist();
    return this.getChangeOrder(co.id);
  }

  async sendChangeOrder(id, options = {}) {
    const co = this.state.changeOrders.find((c) => c.id === id);
    if (!co) {
      throw new ScopeGuardError(`Change Order not found: ${id}`, 404, 'CHANGE_ORDER_NOT_FOUND');
    }
    if (co.status === 'APPROVED') {
      throw new ScopeGuardError('Change Order is already approved.', 409, 'ALREADY_APPROVED');
    }

    const expiresInDays = Number(options.expiresInDays ?? this.state.settings.defaultExpiryDays ?? 14);
    const issued = generatePortalToken(
      { changeOrderId: co.id, version: co.version, expiresInDays },
      this.state.settings.portalSecret
    );

    const now = new Date().toISOString();
    co.status = 'SENT';
    co.sentAt = now;
    co.updatedAt = now;
    co.portalToken = issued.token;
    co.activeTokenHash = sha256Hex(issued.token);
    co.portalExpiresAt = issued.expiresAt;

    this._appendAudit({
      eventType: 'CO_SENT',
      actorType: 'AGENCY',
      actorName: this.state.settings.agencyName,
      entityType: 'CHANGE_ORDER',
      entityId: co.id,
      projectId: co.projectId,
      summary: `Issued signed 1-click approval portal link for ${co.code} v${co.version} (expires ${issued.expiresAt.slice(0, 10)}).`
    });
    this._persist();

    await this._emitWebhook('change_order.sent', {
      changeOrderId: co.id,
      code: co.code,
      version: co.version,
      projectId: co.projectId,
      grandTotal: co.financials.grandTotal,
      currency: co.financials.currency,
      portalPath: `/portal/${issued.token}`,
      expiresAt: issued.expiresAt
    });

    return {
      changeOrder: this.getChangeOrder(co.id),
      portalToken: issued.token,
      portalPath: `/portal/${issued.token}`,
      expiresAt: issued.expiresAt
    };
  }

  /**
   * Increments Change Order version and invalidates previous portal tokens.
   */
  reviseChangeOrder(id, patch = {}) {
    const co = this.state.changeOrders.find((c) => c.id === id);
    if (!co) {
      throw new ScopeGuardError(`Change Order not found: ${id}`, 404, 'CHANGE_ORDER_NOT_FOUND');
    }
    if (co.status === 'APPROVED') {
      throw new ScopeGuardError('Approved Change Orders cannot be revised.', 409, 'CHANGE_ORDER_LOCKED');
    }

    co.version += 1;
    co.status = 'DRAFT';
    co.portalToken = null;
    co.activeTokenHash = null;
    co.portalExpiresAt = null;

    this._appendAudit({
      eventType: 'CO_REVISED',
      actorType: 'AGENCY',
      actorName: this.state.settings.agencyName,
      entityType: 'CHANGE_ORDER',
      entityId: co.id,
      projectId: co.projectId,
      summary: `Bumped ${co.code} to v${co.version}; invalidated previous client approval links.`
    });

    this._persist();
    return this.updateChangeOrder(id, patch);
  }

  // ---- CLIENT 1-CLICK APPROVAL PORTAL ----

  _resolveValidPortalToken(token) {
    const verified = verifyPortalToken(token, this.state.settings.portalSecret);
    if (!verified.valid) {
      const status = verified.reason === 'TOKEN_EXPIRED' ? 410 : 403;
      throw new ScopeGuardError(`Invalid approval link (${verified.reason}).`, status, verified.reason);
    }

    const co = this.state.changeOrders.find((c) => c.id === verified.changeOrderId);
    if (!co) {
      throw new ScopeGuardError('Change Order not found.', 404, 'CHANGE_ORDER_NOT_FOUND');
    }

    // Enforce version & active token hash match so superseded/revoked links cannot be used
    const tokenHash = sha256Hex(token);
    if (co.version !== verified.version || co.activeTokenHash !== tokenHash) {
      throw new ScopeGuardError(
        'This approval link has been superseded by a newer revision.',
        410,
        'TOKEN_SUPERSEDED'
      );
    }

    const project = this.state.projects.find((p) => p.id === co.projectId);
    if (!project) {
      throw new ScopeGuardError('Associated project not found.', 404, 'PROJECT_NOT_FOUND');
    }

    return { co, project, verified };
  }

  /**
   * Returns a strictly sanitized client-safe payload for the 1-Click Approval Portal.
   * Never exposes internal agency blendedCostRate or margin percentages.
   */
  getPortalViewByToken(token, clientMeta = {}) {
    const { co, project, verified } = this._resolveValidPortalToken(token);

    if (co.status === 'SENT' && !co.viewedAt) {
      co.viewedAt = new Date().toISOString();
      this._appendAudit({
        eventType: 'PORTAL_VIEWED',
        actorType: 'CLIENT',
        actorName: project.clientContactName || project.clientName,
        entityType: 'CHANGE_ORDER',
        entityId: co.id,
        projectId: project.id,
        summary: `Client opened approval portal for ${co.code} v${co.version}.`,
        metadata: { ipAddress: clientMeta.ipAddress || 'unknown' }
      });
      this._persist();
    }

    const health = analyzeProjectScopeHealth(project, this.state.changeOrders, []);
    const alreadyApproved = co.status === 'APPROVED';

    const currentContractValue = alreadyApproved
      ? roundMoney(health.revisedContractValue - co.financials.grandTotal, project.currency)
      : health.revisedContractValue;
    const newContractValue = alreadyApproved
      ? health.revisedContractValue
      : roundMoney(health.revisedContractValue + co.financials.grandTotal, project.currency);

    const priorApprovedDays = Math.max(
      0,
      health.approvedImpactDays - (alreadyApproved ? co.scheduleImpactDays : 0)
    );
    const currentEndDate = addBusinessDays(project.baselineEndDate, priorApprovedDays);
    const newEndDate = addBusinessDays(
      project.baselineEndDate,
      priorApprovedDays + co.scheduleImpactDays
    );

    return {
      agency: {
        name: this.state.settings.agencyName,
        initials: this.state.settings.agencyInitials,
        email: this.state.settings.agencyEmail,
        website: this.state.settings.agencyWebsite,
        brandColor: this.state.settings.brandColor
      },
      project: {
        code: project.code,
        name: project.name,
        clientName: project.clientName,
        clientContactName: project.clientContactName,
        clientContactEmail: project.clientContactEmail,
        currency: project.currency,
        baselineContractValue: project.contractValue,
        baselineEndDate: project.baselineEndDate
      },
      impactComparison: {
        beforeContractValue: currentContractValue,
        afterContractValue: newContractValue,
        deltaContractValue: co.financials.grandTotal,
        beforeEndDate: currentEndDate,
        afterEndDate: newEndDate,
        deltaBusinessDays: co.scheduleImpactDays
      },
      changeOrder: {
        id: co.id,
        code: co.code,
        version: co.version,
        title: co.title,
        summary: co.summary,
        rationale: co.rationale,
        scheduleImpactDays: co.scheduleImpactDays,
        rushLevel: co.rushLevel,
        financials: co.financials,
        terms: co.terms,
        status: co.status,
        sentAt: co.sentAt,
        viewedAt: co.viewedAt,
        respondedAt: co.respondedAt,
        expiresAt: verified.expiresAt,
        approvalCertificate: co.approvalCertificate,
        revisionNotes: co.revisionNotes
      },
      canRespond: co.status === 'SENT'
    };
  }

  async respondToPortalToken(token, body = {}, clientMeta = {}) {
    const { co, project } = this._resolveValidPortalToken(token);

    if (co.status !== 'SENT') {
      throw new ScopeGuardError(
        `Change Order is already finalized or awaiting agency update (status: ${co.status}).`,
        409,
        'ALREADY_RESPONDED'
      );
    }

    const action = String(body.action || '').toLowerCase();
    if (!['approve', 'request_revision', 'decline'].includes(action)) {
      throw new ScopeGuardError(
        'Action must be one of: approve, request_revision, decline.',
        400,
        'INVALID_ACTION'
      );
    }

    const signerName = String(body.signerName || project.clientContactName || '').trim();
    const signerEmail = String(body.signerEmail || project.clientContactEmail || '').trim();
    const signerTitle = String(body.signerTitle || '').trim();
    const poNumber = String(body.poNumber || '').trim();
    const comment = String(body.comment || '').trim();
    const now = new Date().toISOString();

    if (action === 'approve') {
      if (!signerName || !signerEmail) {
        throw new ScopeGuardError(
          'signerName and signerEmail are required to legally approve a Change Order.',
          400,
          'SIGNER_REQUIRED'
        );
      }

      const cert = createApprovalCertificate({
        changeOrder: co,
        project,
        signerName,
        signerEmail,
        signerTitle,
        poNumber,
        decision: 'APPROVED',
        comment,
        ipAddress: clientMeta.ipAddress || 'unknown',
        userAgent: clientMeta.userAgent || 'unknown',
        signedAt: now
      });

      co.status = 'APPROVED';
      co.respondedAt = now;
      co.updatedAt = now;
      co.approvalCertificate = cert;

      this._appendAudit({
        eventType: 'CO_APPROVED',
        actorType: 'CLIENT',
        actorName: signerName,
        entityType: 'CHANGE_ORDER',
        entityId: co.id,
        projectId: project.id,
        summary: `${signerName} approved ${co.code} v${co.version} (${co.financials.currency} ${co.financials.grandTotal}, Cert ${cert.certificateId}).`,
        metadata: {
          certificateId: cert.certificateId,
          certificateHash: cert.certificateHash,
          documentSnapshotHash: cert.documentSnapshotHash,
          poNumber
        }
      });
      this._persist();

      await this._emitWebhook('change_order.approved', {
        changeOrderId: co.id,
        code: co.code,
        version: co.version,
        projectId: project.id,
        grandTotal: co.financials.grandTotal,
        currency: co.financials.currency,
        scheduleImpactDays: co.scheduleImpactDays,
        certificate: cert
      });

      return {
        status: co.status,
        approvalCertificate: cert,
        portalView: this.getPortalViewByToken(token, clientMeta)
      };
    }

    if (action === 'request_revision') {
      if (!comment) {
        throw new ScopeGuardError(
          'Please include a revision note explaining what should be adjusted.',
          400,
          'COMMENT_REQUIRED'
        );
      }

      co.status = 'REVISION_REQUESTED';
      co.respondedAt = now;
      co.updatedAt = now;
      co.revisionNotes.push({
        version: co.version,
        by: signerName || 'Client',
        email: signerEmail,
        comment,
        timestamp: now
      });

      this._appendAudit({
        eventType: 'CO_REVISION_REQUESTED',
        actorType: 'CLIENT',
        actorName: signerName || 'Client',
        entityType: 'CHANGE_ORDER',
        entityId: co.id,
        projectId: project.id,
        summary: `Client requested revision on ${co.code} v${co.version}: "${comment.slice(0, 120)}".`
      });
      this._persist();

      await this._emitWebhook('change_order.revision_requested', {
        changeOrderId: co.id,
        code: co.code,
        version: co.version,
        projectId: project.id,
        comment,
        by: signerName
      });

      return {
        status: co.status,
        portalView: this.getPortalViewByToken(token, clientMeta)
      };
    }

    // Decline
    co.status = 'DECLINED';
    co.respondedAt = now;
    co.updatedAt = now;
    co.revisionNotes.push({
      version: co.version,
      by: signerName || 'Client',
      email: signerEmail,
      comment: comment || 'Declined by client; project remains on original SOW baseline.',
      timestamp: now
    });

    this._appendAudit({
      eventType: 'CO_DECLINED',
      actorType: 'CLIENT',
      actorName: signerName || 'Client',
      entityType: 'CHANGE_ORDER',
      entityId: co.id,
      projectId: project.id,
      summary: `Client declined ${co.code} v${co.version}. Original SOW remains unchanged.`
    });
    this._persist();

    await this._emitWebhook('change_order.declined', {
      changeOrderId: co.id,
      code: co.code,
      version: co.version,
      projectId: project.id,
      comment
    });

    return {
      status: co.status,
      portalView: this.getPortalViewByToken(token, clientMeta)
    };
  }

  // ---- AUDIT, WEBHOOKS & DASHBOARD ----

  listAudit(limit = 100) {
    return [...this.state.auditTrail].reverse().slice(0, limit);
  }

  verifyAuditIntegrity() {
    const chainResult = verifyAuditChain(this.state.auditTrail);
    const certificates = this.state.changeOrders
      .filter((co) => Boolean(co.approvalCertificate))
      .map((co) => {
        const res = verifyApprovalCertificate(co.approvalCertificate);
        return {
          changeOrderId: co.id,
          code: co.code,
          certificateId: co.approvalCertificate.certificateId,
          valid: res.valid
        };
      });
    const allCertificatesValid = certificates.every((c) => c.valid);
    return {
      valid: chainResult.valid && allCertificatesValid,
      auditChain: chainResult,
      certificatesChecked: certificates.length,
      certificatesValid: allCertificatesValid,
      certificates
    };
  }

  listWebhookDeliveries() {
    return this.state.webhookDeliveries;
  }

  getDashboardSummary() {
    const projects = this.listProjects();

    // Group totals by currency + headline USD-equivalent aggregate for multi-currency visibility
    const approvedByCurrency = {};
    const pendingByCurrency = {};
    const unbilledCreepByCurrency = {};

    let totalApprovedCount = 0;
    let totalPendingCount = 0;
    let turnaroundMinutes = [];

    for (const co of this.state.changeOrders) {
      const cur = co.financials.currency || 'USD';
      if (co.status === 'APPROVED') {
        totalApprovedCount += 1;
        approvedByCurrency[cur] = roundMoney(
          (approvedByCurrency[cur] || 0) + co.financials.grandTotal,
          cur
        );
        if (co.sentAt && co.respondedAt) {
          const mins = (new Date(co.respondedAt) - new Date(co.sentAt)) / 60000;
          if (mins >= 0) turnaroundMinutes.push(mins);
        }
      } else if (['DRAFT', 'SENT', 'REVISION_REQUESTED'].includes(co.status)) {
        totalPendingCount += 1;
        pendingByCurrency[cur] = roundMoney(
          (pendingByCurrency[cur] || 0) + co.financials.grandTotal,
          cur
        );
      }
    }

    for (const p of projects) {
      const cur = p.currency || 'USD';
      unbilledCreepByCurrency[cur] = roundMoney(
        (unbilledCreepByCurrency[cur] || 0) + p.health.unbilledCreepValue,
        cur
      );
    }

    const avgTurnaroundMinutes =
      turnaroundMinutes.length > 0
        ? Math.round(turnaroundMinutes.reduce((a, b) => a + b, 0) / turnaroundMinutes.length)
        : 0;

    const avgMarginSaved =
      projects.length > 0
        ? Math.round(
            (projects.reduce((s, p) => s + p.health.marginPointsSaved, 0) / projects.length) * 10
          ) / 10
        : 0;

    const integrity = this.verifyAuditIntegrity();

    return {
      agency: this.getPublicSettings(),
      kpis: {
        activeProjects: projects.length,
        atRiskProjects: projects.filter((p) =>
          ['AT_RISK', 'CRITICAL'].includes(p.health.healthStatus)
        ).length,
        approvedChangeOrders: totalApprovedCount,
        pendingChangeOrders: totalPendingCount,
        openScopeRequests: this.state.scopeRequests.filter((r) => r.status !== 'CONVERTED').length,
        approvedByCurrency,
        pendingByCurrency,
        unbilledCreepByCurrency,
        avgTurnaroundMinutes,
        avgMarginPointsSaved: avgMarginSaved,
        auditIntegrityValid: integrity.valid,
        auditEntriesCount: this.state.auditTrail.length
      },
      projects,
      recentChangeOrders: this.listChangeOrders().slice(0, 8),
      recentRequests: this.listRequests().slice(0, 6)
    };
  }

  getProjectAuditBundle(projectId) {
    const projectDetail = this.getProject(projectId);
    const projectAudit = this.state.auditTrail.filter((e) => e.projectId === projectId);
    const globalVerification = this.verifyAuditIntegrity();

    return {
      exportedAt: new Date().toISOString(),
      product: 'ScopeGuard v1.0',
      agency: this.getPublicSettings(),
      project: projectDetail,
      projectAuditEvents: projectAudit,
      ledgerVerification: globalVerification
    };
  }
}
