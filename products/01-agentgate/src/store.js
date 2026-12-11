import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createAuditEntry, verifyAuditChain } from './audit-chain.js';
import { evaluatePolicies } from './policy-engine.js';
import { DEFAULT_POLICIES, SIMULATION_SCENARIOS } from './seed.js';

export class AgentGateStore {
  constructor(options = {}) {
    this.dataDir = options.dataDir || null;
    this.stateFile = this.dataDir ? path.join(this.dataDir, 'agentgate-state.json') : null;
    this.demoApiKey = options.apiKey || process.env.AGENTGATE_API_KEY || 'ag_live_demo_9f8e7d6c5b4a3210';
    this.webhookSecret = options.webhookSecret || process.env.AGENTGATE_WEBHOOK_SECRET || 'whsec_agentgate_local_demo';
    this.simCursor = 0;

    this.state = {
      workspace: {
        id: 'ws_default',
        name: 'Default Production Workspace',
        plan: 'PRO_SELF_HOSTED',
        created_at: new Date().toISOString()
      },
      api_keys: [
        {
          id: 'key_default_live',
          name: 'Default Live Key',
          key: this.demoApiKey,
          role: 'admin',
          active: true,
          created_at: new Date().toISOString()
        }
      ],
      policies: structuredClone(DEFAULT_POLICIES),
      actions: [],
      audit_log: []
    };

    if (this.stateFile) {
      fs.mkdirSync(this.dataDir, { recursive: true });
      if (fs.existsSync(this.stateFile)) {
        this._load();
      } else {
        if (options.seedDemo !== false) {
          this._seedInitialData();
        }
        this._persist();
      }
    } else if (options.seedDemo) {
      this._seedInitialData();
    }
  }

  _load() {
    const raw = fs.readFileSync(this.stateFile, 'utf8');
    const parsed = JSON.parse(raw);
    this.state = {
      ...this.state,
      ...parsed
    };
  }

  _persist() {
    if (!this.stateFile) return;
    const tmpFile = `${this.stateFile}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify(this.state, null, 2), 'utf8');
    fs.renameSync(tmpFile, this.stateFile);
  }

  _appendAudit(event_type, actor, target_id, details) {
    const entry = createAuditEntry(this.state.audit_log, {
      event_type,
      actor,
      target_id,
      details
    });
    this.state.audit_log.push(entry);
    return entry;
  }

  _seedInitialData() {
    this._appendAudit('WORKSPACE_INITIALIZED', 'system', this.state.workspace.id, {
      policies_loaded: this.state.policies.length
    });
    // Seed 4 initial realistic actions so the dashboard immediately shows rich operational value
    for (let i = 0; i < 4; i++) {
      this.submitAction(SIMULATION_SCENARIOS[i], 'demo-seeder');
    }
    this.simCursor = 4;
  }

  getApiKeys() {
    return this.state.api_keys;
  }

  listPolicies() {
    return [...this.state.policies].sort((a, b) => (b.priority ?? 50) - (a.priority ?? 50));
  }

  createPolicy(input, actor = 'admin') {
    const policy = {
      id: `pol_${crypto.randomBytes(5).toString('hex')}`,
      name: String(input.name || 'Untitled Policy').trim(),
      description: String(input.description || '').trim(),
      enabled: input.enabled !== false,
      priority: Number.isFinite(Number(input.priority)) ? Number(input.priority) : 50,
      decision: ['AUTO_APPROVE', 'REQUIRE_APPROVAL', 'AUTO_REJECT'].includes(input.decision)
        ? input.decision
        : 'REQUIRE_APPROVAL',
      sla_minutes: Number.isFinite(Number(input.sla_minutes)) ? Number(input.sla_minutes) : 60,
      conditions: Array.isArray(input.conditions) ? input.conditions : [],
      created_at: new Date().toISOString()
    };
    this.state.policies.push(policy);
    this._appendAudit('POLICY_CREATED', actor, policy.id, {
      name: policy.name,
      decision: policy.decision,
      priority: policy.priority
    });
    this._persist();
    return policy;
  }

  updatePolicy(id, patch, actor = 'admin') {
    const idx = this.state.policies.findIndex((p) => p.id === id);
    if (idx === -1) return null;
    const current = this.state.policies[idx];
    const updated = {
      ...current,
      name: patch.name !== undefined ? String(patch.name).trim() : current.name,
      description: patch.description !== undefined ? String(patch.description).trim() : current.description,
      enabled: patch.enabled !== undefined ? Boolean(patch.enabled) : current.enabled,
      priority: patch.priority !== undefined ? Number(patch.priority) : current.priority,
      decision: ['AUTO_APPROVE', 'REQUIRE_APPROVAL', 'AUTO_REJECT'].includes(patch.decision)
        ? patch.decision
        : current.decision,
      sla_minutes: patch.sla_minutes !== undefined ? Number(patch.sla_minutes) : current.sla_minutes,
      conditions: Array.isArray(patch.conditions) ? patch.conditions : current.conditions,
      updated_at: new Date().toISOString()
    };
    this.state.policies[idx] = updated;
    this._appendAudit('POLICY_UPDATED', actor, id, { enabled: updated.enabled, decision: updated.decision });
    this._persist();
    return updated;
  }

  deletePolicy(id, actor = 'admin') {
    const idx = this.state.policies.findIndex((p) => p.id === id);
    if (idx === -1) return false;
    const [removed] = this.state.policies.splice(idx, 1);
    this._appendAudit('POLICY_DELETED', actor, id, { name: removed.name });
    this._persist();
    return true;
  }

  submitAction(input, actor = 'agent') {
    const now = new Date();
    const normalized = {
      id: `act_${crypto.randomBytes(6).toString('hex')}`,
      agent_id: String(input.agent_id || 'unknown-agent').trim(),
      tool_name: String(input.tool_name || 'unknown_tool').trim(),
      environment: String(input.environment || 'production').trim(),
      estimated_cost_usd: Number.isFinite(Number(input.estimated_cost_usd)) ? Number(input.estimated_cost_usd) : 0,
      summary: String(input.summary || `${input.tool_name || 'action'} requested by ${input.agent_id || 'agent'}`).trim(),
      reasoning: String(input.reasoning || '').trim(),
      payload: input.payload && typeof input.payload === 'object' ? input.payload : {},
      callback_url: typeof input.callback_url === 'string' && input.callback_url.trim() ? input.callback_url.trim() : null,
      risk_score: input.risk_score
    };

    const evaluation = evaluatePolicies(normalized, this.state.policies);
    const expires_at =
      evaluation.status === 'PENDING_REVIEW'
        ? new Date(now.getTime() + evaluation.sla_minutes * 60_000).toISOString()
        : null;

    const action = {
      ...normalized,
      risk_score: evaluation.risk_score,
      status: evaluation.status,
      decision_source: evaluation.status === 'PENDING_REVIEW' ? 'POLICY_QUEUE' : 'POLICY_AUTO',
      matched_policy_id: evaluation.matched_policy_id,
      matched_policy_name: evaluation.matched_policy_name,
      policy_reason: evaluation.reason,
      sla_minutes: evaluation.sla_minutes,
      created_at: now.toISOString(),
      expires_at,
      reviewed_at: evaluation.status === 'PENDING_REVIEW' ? null : now.toISOString(),
      reviewer: evaluation.status === 'PENDING_REVIEW' ? null : 'policy-engine',
      review_note: evaluation.status === 'PENDING_REVIEW' ? null : evaluation.reason,
      review_latency_ms: evaluation.status === 'PENDING_REVIEW' ? null : 0,
      webhook_deliveries: []
    };

    this.state.actions.unshift(action);
    this._appendAudit('ACTION_SUBMITTED', actor, action.id, {
      agent_id: action.agent_id,
      tool_name: action.tool_name,
      status: action.status,
      risk_score: action.risk_score,
      estimated_cost_usd: action.estimated_cost_usd,
      matched_policy_id: action.matched_policy_id
    });
    this._persist();
    return action;
  }

  getAction(id) {
    return this.state.actions.find((a) => a.id === id) || null;
  }

  listActions(filters = {}) {
    let items = this.state.actions;
    if (filters.status && filters.status !== 'ALL') {
      items = items.filter((a) => a.status === filters.status);
    }
    if (filters.agent_id) {
      items = items.filter((a) => a.agent_id === filters.agent_id);
    }
    if (filters.search) {
      const q = String(filters.search).toLowerCase();
      items = items.filter(
        (a) =>
          a.id.toLowerCase().includes(q) ||
          a.agent_id.toLowerCase().includes(q) ||
          a.tool_name.toLowerCase().includes(q) ||
          a.summary.toLowerCase().includes(q)
      );
    }
    return items;
  }

  reviewAction(id, { decision, reviewer = 'ops-reviewer', note = '' }) {
    const action = this.getAction(id);
    if (!action) return { error: 'NOT_FOUND' };
    if (action.status !== 'PENDING_REVIEW') {
      return { error: 'ALREADY_DECIDED', action };
    }

    const now = new Date();
    const latency = Math.max(0, now.getTime() - new Date(action.created_at).getTime());

    action.status = decision === 'APPROVE' ? 'APPROVED' : 'REJECTED';
    action.decision_source = 'HUMAN_REVIEW';
    action.reviewed_at = now.toISOString();
    action.reviewer = String(reviewer || 'ops-reviewer').trim();
    action.review_note = String(note || '').trim();
    action.review_latency_ms = latency;

    this._appendAudit(
      decision === 'APPROVE' ? 'ACTION_APPROVED' : 'ACTION_REJECTED',
      action.reviewer,
      action.id,
      {
        tool_name: action.tool_name,
        estimated_cost_usd: action.estimated_cost_usd,
        review_note: action.review_note,
        review_latency_ms: latency
      }
    );
    this._persist();
    return { action };
  }

  recordWebhookDelivery(actionId, deliveryResult) {
    const action = this.getAction(actionId);
    if (!action) return;
    action.webhook_deliveries.push(deliveryResult);
    this._appendAudit('WEBHOOK_DISPATCHED', 'system', actionId, {
      ok: deliveryResult.ok,
      status: deliveryResult.status
    });
    this._persist();
  }

  simulateNextAction() {
    const scenario = SIMULATION_SCENARIOS[this.simCursor % SIMULATION_SCENARIOS.length];
    this.simCursor += 1;
    return this.submitAction(scenario, 'live-simulator');
  }

  getAuditLog(limit = 100) {
    const total = this.state.audit_log.length;
    const slice = this.state.audit_log.slice(Math.max(0, total - limit)).reverse();
    return { total, entries: slice };
  }

  verifyAudit() {
    return verifyAuditChain(this.state.audit_log);
  }

  getMetrics() {
    const actions = this.state.actions;
    const total = actions.length;
    const pending = actions.filter((a) => a.status === 'PENDING_REVIEW').length;
    const autoApproved = actions.filter((a) => a.status === 'AUTO_APPROVED').length;
    const autoRejected = actions.filter((a) => a.status === 'AUTO_REJECTED').length;
    const humanApproved = actions.filter((a) => a.status === 'APPROVED').length;
    const humanRejected = actions.filter((a) => a.status === 'REJECTED').length;

    const riskValueProtectedUsd = actions
      .filter((a) => a.status === 'REJECTED' || a.status === 'AUTO_REJECTED')
      .reduce((sum, a) => sum + (Number(a.estimated_cost_usd) || 0), 0);

    const pendingExposureUsd = actions
      .filter((a) => a.status === 'PENDING_REVIEW')
      .reduce((sum, a) => sum + (Number(a.estimated_cost_usd) || 0), 0);

    const humanReviewed = actions.filter((a) => a.decision_source === 'HUMAN_REVIEW' && typeof a.review_latency_ms === 'number');
    const avgReviewLatencyMs =
      humanReviewed.length > 0
        ? Math.round(humanReviewed.reduce((s, a) => s + a.review_latency_ms, 0) / humanReviewed.length)
        : 0;

    const byAgentMap = new Map();
    for (const a of actions) {
      const current = byAgentMap.get(a.agent_id) || { agent_id: a.agent_id, total: 0, pending: 0, rejected: 0, exposure_usd: 0 };
      current.total += 1;
      if (a.status === 'PENDING_REVIEW') current.pending += 1;
      if (a.status === 'REJECTED' || a.status === 'AUTO_REJECTED') current.rejected += 1;
      current.exposure_usd += Number(a.estimated_cost_usd) || 0;
      byAgentMap.set(a.agent_id, current);
    }

    return {
      workspace: this.state.workspace,
      total_actions: total,
      pending_review: pending,
      auto_approved: autoApproved,
      auto_rejected: autoRejected,
      human_approved: humanApproved,
      human_rejected: humanRejected,
      automation_rate_pct: total > 0 ? Math.round(((autoApproved + autoRejected) / total) * 100) : 0,
      risk_value_protected_usd: riskValueProtectedUsd,
      pending_exposure_usd: pendingExposureUsd,
      avg_review_latency_ms: avgReviewLatencyMs,
      active_policies: this.state.policies.filter((p) => p.enabled).length,
      audit_chain_length: this.state.audit_log.length,
      by_agent: Array.from(byAgentMap.values())
    };
  }
}
