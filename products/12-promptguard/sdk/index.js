import crypto from 'node:crypto';

/**
 * Timing-safe verification of PromptGuard HMAC-SHA256 Security Webhook signatures.
 */
export function verifyWebhookSignature(rawBody, signatureHeader, secret, { toleranceSec = 300, nowSec = Math.floor(Date.now() / 1000) } = {}) {
  if (!signatureHeader || !secret) return { valid: false, reason: 'MISSING_SIGNATURE_OR_SECRET' };
  const parts = String(signatureHeader).split(',').map((s) => s.trim());
  let timestamp = null;
  const sigs = [];
  for (const part of parts) {
    const [k, v] = part.split('=');
    if (k === 't') timestamp = Number.parseInt(v, 10);
    if (k === 'v1' && v) sigs.push(v);
  }
  if (!timestamp || !Number.isFinite(timestamp) || sigs.length === 0) {
    return { valid: false, reason: 'MALFORMED_SIGNATURE_HEADER' };
  }
  if (Math.abs(nowSec - timestamp) > toleranceSec) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_TOLERANCE' };
  }
  const expected = crypto.createHmac('sha256', secret).update(`${timestamp}.${rawBody}`).digest('hex');
  const bufExp = Buffer.from(expected, 'utf8');
  const matched = sigs.some((sig) => {
    const bufSig = Buffer.from(sig, 'utf8');
    return bufSig.length === bufExp.length && crypto.timingSafeEqual(bufSig, bufExp);
  });
  return matched ? { valid: true, timestamp } : { valid: false, reason: 'SIGNATURE_MISMATCH' };
}

/**
 * Official Zero-Dependency PromptGuard Node.js SDK Client
 */
export class PromptGuardClient {
  constructor({ baseUrl, apiKey, tenantId = null, policyId = null, timeoutMs = 15000 } = {}) {
    if (!baseUrl) throw new Error('PromptGuardClient requires baseUrl');
    this.baseUrl = String(baseUrl).replace(/\/+$/, '');
    this.apiKey = apiKey || '';
    this.tenantId = tenantId;
    this.policyId = policyId;
    this.timeoutMs = timeoutMs;
  }

  async request(method, pathname, body = undefined, extraHeaders = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    const headers = {
      'content-type': 'application/json',
      ...extraHeaders
    };
    if (this.apiKey) {
      headers.authorization = `Bearer ${this.apiKey}`;
    }
    try {
      const res = await fetch(`${this.baseUrl}${pathname}`, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller.signal
      });
      const text = await res.text();
      let data;
      try {
        data = JSON.parse(text);
      } catch {
        data = text;
      }
      if (!res.ok) {
        const err = new Error(data?.error?.message || `PromptGuard HTTP ${res.status}`);
        err.status = res.status;
        err.code = data?.error?.code || 'PROMPTGUARD_HTTP_ERROR';
        err.body = data;
        throw err;
      }
      return data;
    } finally {
      clearTimeout(timer);
    }
  }

  health() {
    return this.request('GET', '/health');
  }

  scan({ prompt, messages, tenantId = this.tenantId, policyId = this.policyId, customRules } = {}) {
    return this.request('POST', '/api/guard/scan', { prompt, messages, tenantId, policyId, customRules });
  }

  scrub({ text, messages, tenantId = this.tenantId, policyId = this.policyId, entityActions, ttlSeconds, ephemeral } = {}) {
    return this.request('POST', '/api/guard/scrub', { text, messages, tenantId, policyId, entityActions, ttlSeconds, ephemeral });
  }

  rehydrate({ vaultSessionId, text, burnAfterRead = false }) {
    return this.request('POST', '/api/guard/rehydrate', { vaultSessionId, text, burnAfterRead });
  }

  validateOutput({ output, schema, schemaId, tenantId = this.tenantId, policyId = this.policyId, canaryTokens, extractJson = true }) {
    return this.request('POST', '/api/guard/validate-output', {
      output,
      schema,
      schemaId,
      tenantId,
      policyId,
      canaryTokens,
      extractJson
    });
  }

  generateCanary({ prefix = 'PG_CANARY', attachToPolicyId = null } = {}) {
    return this.request('POST', '/api/guard/canary', { prefix, attachToPolicyId });
  }

  /**
   * Drop-in OpenAI-compatible Chat Completions call through PromptGuard Governance Proxy.
   */
  chatCompletions({
    model = 'pg-sandbox-llm-v1',
    messages,
    temperature,
    max_tokens,
    tenantId = this.tenantId,
    policyId = this.policyId,
    schemaId = null,
    schema = null,
    routeId = null,
    rehydrate = true,
    canaryTokens = []
  }) {
    const payload = {
      model,
      messages,
      promptguard: {
        tenantId,
        policyId,
        schemaId,
        schema,
        routeId,
        rehydrate,
        canaryTokens
      }
    };
    if (temperature !== undefined) payload.temperature = temperature;
    if (max_tokens !== undefined) payload.max_tokens = max_tokens;
    return this.request('POST', '/v1/chat/completions', payload);
  }

  /**
   * High-level wrapper: guards an arbitrary custom LLM callback with injection scanning,
   * vaulted PII scrubbing before calling `llmFn`, output validation, and transparent re-hydration.
   */
  async guardPrompt({ prompt, tenantId = this.tenantId, policyId = this.policyId, schema = null, llmFn }) {
    if (typeof llmFn !== 'function') throw new Error('guardPrompt requires an async llmFn(scrubbedPrompt)');
    const scanRes = await this.scan({ prompt, tenantId, policyId });
    if (scanRes.blocked) {
      const err = new Error('Prompt blocked by PromptGuard Injection Firewall');
      err.code = 'PROMPT_INJECTION_BLOCKED';
      err.scan = scanRes;
      throw err;
    }
    const scrubRes = await this.scrub({ text: prompt, tenantId, policyId });
    const rawOutput = await llmFn(scrubRes.scrubbedText);
    const outRes = await this.validateOutput({ output: rawOutput, schema, tenantId, policyId });
    if (!outRes.valid) {
      const err = new Error('Model output failed PromptGuard outbound validation');
      err.code = 'UNSAFE_OUTPUT_BLOCKED';
      err.validation = outRes;
      throw err;
    }
    let finalOutput = rawOutput;
    if (scrubRes.vaultSessionId) {
      const rehyd = await this.rehydrate({ vaultSessionId: scrubRes.vaultSessionId, text: rawOutput });
      finalOutput = rehyd.rehydratedText;
    }
    return {
      output: finalOutput,
      parsedJson: outRes.parsedJson,
      riskScore: scanRes.riskScore,
      piiScrubbedCount: scrubRes.detections.length,
      vaultSessionId: scrubRes.vaultSessionId
    };
  }

  verifyAuditChain() {
    return this.request('GET', '/api/audit/verify');
  }

  createPortalLink(tenantId = this.tenantId, { ttlSeconds = 86400 } = {}) {
    return this.request('POST', `/api/tenants/${encodeURIComponent(tenantId)}/portal-link`, { ttlSeconds });
  }
}

/**
 * Express / Connect Middleware that scans & scrubs incoming AI prompt payloads before route handlers run.
 * Attaches `req.promptguard` containing scan result, scrubbedText/scrubbedMessages, and vaultSessionId.
 */
export function promptGuardMiddleware({
  client,
  extractPrompt = (req) => req.body?.prompt,
  extractMessages = (req) => req.body?.messages,
  extractTenantId = (req) => req.headers?.['x-tenant-id'] || client.tenantId,
  scrubPii = true
}) {
  if (!client) throw new Error('promptGuardMiddleware requires a PromptGuardClient instance');
  return async function promptGuardHandler(req, res, next) {
    try {
      const tenantId = extractTenantId(req);
      const prompt = extractPrompt(req);
      const messages = extractMessages(req);

      const scan = await client.scan({ prompt, messages, tenantId });
      if (scan.blocked) {
        return res.status(403).json({
          error: {
            code: 'PROMPT_INJECTION_BLOCKED',
            message: 'Request blocked by PromptGuard Injection Firewall',
            riskScore: scan.riskScore,
            categories: scan.categories
          }
        });
      }

      let scrub = null;
      if (scrubPii && (prompt || messages)) {
        scrub = await client.scrub({ text: prompt, messages, tenantId });
        if (req.body) {
          if (scrub.scrubbedText !== undefined && req.body.prompt !== undefined) {
            req.body.prompt = scrub.scrubbedText;
          }
          if (scrub.scrubbedMessages !== undefined && req.body.messages !== undefined) {
            req.body.messages = scrub.scrubbedMessages;
          }
        }
      }

      req.promptguard = {
        tenantId,
        scan,
        scrub,
        vaultSessionId: scrub?.vaultSessionId || null
      };
      return next();
    } catch (err) {
      if (err.status === 422 && err.code === 'PROHIBITED_SECRET_BLOCKED') {
        return res.status(422).json(err.body);
      }
      return next(err);
    }
  };
}
