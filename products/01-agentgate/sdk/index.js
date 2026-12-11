import { verifyWebhookSignature, signWebhookPayload } from '../src/webhook-dispatcher.js';

export { verifyWebhookSignature, signWebhookPayload };

/**
 * Official zero-dependency JavaScript SDK for AgentGate.
 * Drop-in Human-in-the-Loop approval middleware for AI Agents.
 */
export class AgentGateClient {
  /**
   * @param {object} config
   * @param {string} config.baseUrl - e.g. 'http://127.0.0.1:4310'
   * @param {string} config.apiKey - AgentGate API key
   * @param {number} [config.timeoutMs=10000] - HTTP request timeout
   */
  constructor({ baseUrl, apiKey, timeoutMs = 10000 } = {}) {
    if (!baseUrl) throw new Error('AgentGateClient requires "baseUrl".');
    if (!apiKey) throw new Error('AgentGateClient requires "apiKey".');
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.apiKey = apiKey;
    this.timeoutMs = timeoutMs;
  }

  async _request(method, path, body = undefined) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await fetch(`${this.baseUrl}${path}`, {
        method,
        headers: {
          'Authorization': `Bearer ${this.apiKey}`,
          'Content-Type': 'application/json'
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller.signal
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        const err = new Error(data.message || `AgentGate API error (${res.status})`);
        err.status = res.status;
        err.code = data.error || 'API_ERROR';
        err.response = data;
        throw err;
      }
      return data;
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * Submits an AI agent action for policy evaluation and optional human approval.
   */
  async submitAction(actionInput) {
    const res = await this._request('POST', '/api/v1/actions', actionInput);
    return res.action;
  }

  /**
   * Retrieves the latest state of an action by ID.
   */
  async getAction(actionId) {
    const res = await this._request('GET', `/api/v1/actions/${encodeURIComponent(actionId)}`);
    return res.action;
  }

  /**
   * Lists actions with optional filters (status, agent_id, search).
   */
  async listActions(filters = {}) {
    const params = new URLSearchParams();
    if (filters.status) params.set('status', filters.status);
    if (filters.agent_id) params.set('agent_id', filters.agent_id);
    if (filters.search) params.set('search', filters.search);
    const qs = params.toString() ? `?${params.toString()}` : '';
    const res = await this._request('GET', `/api/v1/actions${qs}`);
    return res.actions;
  }

  /**
   * Approves a pending action.
   */
  async approveAction(actionId, { reviewer, note } = {}) {
    return this._request('POST', `/api/v1/actions/${encodeURIComponent(actionId)}/approve`, {
      reviewer,
      note
    });
  }

  /**
   * Rejects a pending action.
   */
  async rejectAction(actionId, { reviewer, note } = {}) {
    return this._request('POST', `/api/v1/actions/${encodeURIComponent(actionId)}/reject`, {
      reviewer,
      note
    });
  }

  /**
   * Polls until an action leaves PENDING status or timeoutMs elapses.
   */
  async waitForDecision(actionId, { pollIntervalMs = 250, timeoutMs = 30000 } = {}) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const action = await this.getAction(actionId);
      if (action.status !== 'PENDING_REVIEW') {
        return action;
      }
      await new Promise((r) => setTimeout(r, pollIntervalMs));
    }
    const err = new Error(`Timed out waiting for approval decision on action ${actionId}`);
    err.code = 'APPROVAL_TIMEOUT';
    throw err;
  }

  /**
   * High-level guard wrapper: submits action, waits for approval if PENDING,
   * and executes `executorFn(action)` ONLY if APPROVED or AUTO_APPROVED.
   */
  async guard(actionInput, executorFn, waitOptions = {}) {
    let action = await this.submitAction(actionInput);
    if (action.status === 'PENDING_REVIEW') {
      action = await this.waitForDecision(action.id, waitOptions);
    }
    if (action.status === 'APPROVED' || action.status === 'AUTO_APPROVED') {
      const result = typeof executorFn === 'function' ? await executorFn(action) : null;
      return { allowed: true, action, result };
    }
    return { allowed: false, action, result: null };
  }

  /**
   * Verifies the cryptographic integrity of the workspace audit chain.
   */
  async verifyAuditChain() {
    return this._request('GET', '/api/v1/audit/verify');
  }
}
