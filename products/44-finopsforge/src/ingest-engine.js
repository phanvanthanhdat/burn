'use strict';

const {
  MICROS_PER_USD,
  randomId,
  sha256Hex,
  parseUsdToMicros,
  sanitizeObject
} = require('./security');

/**
 * RFC 4180 compliant CSV parser supporting UTF-8 BOM, quoted commas,
 * escaped double-quotes (""), and embedded newlines.
 */
function parseCsv(text) {
  const input = String(text || '').replace(/^\uFEFF/, '');
  const rows = [];
  let row = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    if (inQuotes) {
      if (ch === '"') {
        if (input[i + 1] === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(field);
      field = '';
    } else if (ch === '\r') {
      if (input[i + 1] === '\n') i += 1;
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else if (ch === '\n') {
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  const nonEmpty = rows.filter((r) => r.some((cell) => String(cell).trim() !== ''));
  if (nonEmpty.length === 0) return [];
  const headers = nonEmpty[0].map((h) => String(h).trim());
  const records = [];
  for (let r = 1; r < nonEmpty.length; r += 1) {
    const obj = {};
    for (let c = 0; c < headers.length; c += 1) {
      obj[headers[c]] = nonEmpty[r][c] !== undefined ? String(nonEmpty[r][c]).trim() : '';
    }
    records.push(obj);
  }
  return records;
}

function parseTagsField(rawTags) {
  if (!rawTags) return {};
  if (typeof rawTags === 'object' && !Array.isArray(rawTags)) {
    const clean = {};
    for (const [k, v] of Object.entries(rawTags)) {
      if (k && v !== undefined && v !== null && String(v).trim() !== '') {
        clean[String(k).trim()] = String(v).trim();
      }
    }
    return sanitizeObject(clean);
  }
  const str = String(rawTags).trim();
  if (!str) return {};
  if (str.startsWith('{')) {
    try {
      const parsed = JSON.parse(str);
      return parseTagsField(parsed);
    } catch {
      // fall through to key=value parsing
    }
  }
  const out = {};
  for (const part of str.split(/[;|]/)) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      if (k && v) out[k] = v;
    }
  }
  return sanitizeObject(out);
}

function normalizeDateDay(rawDate) {
  if (!rawDate) return new Date().toISOString().slice(0, 10);
  const str = String(rawDate).trim();
  if (/^\d{4}-\d{2}-\d{2}/.test(str)) {
    return str.slice(0, 10);
  }
  const parsed = new Date(str);
  if (!Number.isNaN(parsed.getTime())) {
    return parsed.toISOString().slice(0, 10);
  }
  return new Date().toISOString().slice(0, 10);
}

function inferWorkloadKind(provider, serviceCategory, serviceName, aiModel) {
  if (aiModel) return 'ai';
  const haystack = `${provider} ${serviceCategory} ${serviceName}`.toLowerCase();
  if (/(openai|anthropic|gemini|bedrock|vertex|llm|token|h100|a100|gpu|inference|sagemaker|together|ai)/.test(haystack)) {
    return 'ai';
  }
  return 'cloud';
}

function normalizeFocusRow(raw, sourceFormat = 'focus-1.0') {
  const row = sanitizeObject(raw || {});
  const chargeDate = normalizeDateDay(
    row.ChargePeriodStart || row.chargeDate || row.date || row.UsageStartDate || row.BillingPeriodStart
  );
  const provider = String(row.ProviderName || row.provider || 'Unknown').trim();
  const serviceName = String(row.ServiceName || row.serviceName || row.service || 'Unknown Service').trim();
  const serviceCategory = String(row.ServiceCategory || row.serviceCategory || 'Compute').trim();
  const resourceId = String(row.ResourceId || row.resourceId || `${provider.toLowerCase()}:${serviceName.toLowerCase()}`).trim();
  const resourceName = String(row.ResourceName || row.resourceName || resourceId).trim();
  const region = String(row.RegionName || row.region || 'us-east-1').trim();
  const subAccountId = String(row.SubAccountId || row.subAccountId || row.accountId || 'prod-main').trim();

  const billedCostMicros = row.billedCostMicros !== undefined
    ? Math.trunc(Number(row.billedCostMicros) || 0)
    : parseUsdToMicros(row.BilledCost !== undefined ? row.BilledCost : (row.billedCost ?? row.cost ?? 0));
  const effectiveCostMicros = row.effectiveCostMicros !== undefined
    ? Math.trunc(Number(row.effectiveCostMicros) || 0)
    : (row.EffectiveCost !== undefined ? parseUsdToMicros(row.EffectiveCost) : billedCostMicros);

  const pricingQuantity = Number(row.PricingQuantity ?? row.pricingQuantity ?? row.quantity ?? 1) || 0;
  const pricingUnit = String(row.PricingUnit || row.pricingUnit || row.unit || 'Units').trim();
  const aiModel = row.aiModel || row.AiModel || null;
  const tags = parseTagsField(row.Tags || row.tags);
  if (row.costCenter && !tags.cost_center) tags.cost_center = String(row.costCenter);
  if (row.tenantId && !tags.tenant) tags.tenant = String(row.tenantId);
  if (row.env && !tags.env) tags.env = String(row.env);
  if (row.owner && !tags.owner) tags.owner = String(row.owner);

  const workloadKind = row.workloadKind || inferWorkloadKind(provider, serviceCategory, serviceName, aiModel);

  const dedupKey = row.dedupKey || row.idempotencyKey || sha256Hex(
    `${sourceFormat}|${chargeDate}|${provider}|${serviceName}|${resourceId}|${region}|${effectiveCostMicros}|${pricingQuantity}|${JSON.stringify(tags)}|${row.lineItemId || ''}`
  );

  return {
    id: randomId('cost'),
    dedupKey,
    sourceFormat,
    chargeDate,
    provider,
    serviceName,
    serviceCategory,
    workloadKind,
    resourceId,
    resourceName,
    region,
    subAccountId,
    billedCostMicros,
    effectiveCostMicros,
    pricingQuantity,
    pricingUnit,
    aiModel: aiModel ? String(aiModel) : null,
    aiMetrics: row.aiMetrics || null,
    tags,
    costCenter: row.costCenter || tags.cost_center || null,
    tenantId: row.tenantId || tags.tenant || null,
    ingestedAt: new Date().toISOString()
  };
}

/**
 * AWS Cost & Usage Report (CUR) row adapter -> FOCUS 1.0 canonical line item.
 */
function normalizeAwsCurRow(raw) {
  const row = sanitizeObject(raw || {});
  const tags = {};
  for (const [k, v] of Object.entries(row)) {
    if (!v) continue;
    if (k.startsWith('resourceTags/user:')) {
      tags[k.slice('resourceTags/user:'.length)] = String(v).trim();
    } else if (k.startsWith('resourceTags/aws:')) {
      tags[`aws_${k.slice('resourceTags/aws:'.length)}`] = String(v).trim();
    }
  }
  const productCode = row['lineItem/ProductCode'] || row.ProductCode || 'AmazonEC2';
  const usageType = row['lineItem/UsageType'] || row.UsageType || '';
  const serviceCategory = /RDS|Dynamo|Aurora/i.test(productCode)
    ? 'Databases'
    : /S3|EBS|EFS/i.test(productCode)
      ? 'Storage'
      : /Bedrock|SageMaker/i.test(productCode)
        ? 'AI and Machine Learning'
        : /VPC|CloudFront|NAT/i.test(productCode + usageType)
          ? 'Networking'
          : 'Compute';

  const unblended = row['lineItem/UnblendedCost'] ?? row.UnblendedCost ?? 0;
  const effective = row['savingsPlan/SavingsPlanEffectiveCost'] ||
    row['reservation/EffectiveCost'] ||
    row['lineItem/NetUnblendedCost'] ||
    unblended;

  return normalizeFocusRow({
    lineItemId: row['identity/LineItemId'] || '',
    ChargePeriodStart: row['lineItem/UsageStartDate'] || row.UsageStartDate,
    ProviderName: 'AWS',
    ServiceName: productCode,
    ServiceCategory: serviceCategory,
    ResourceId: row['lineItem/ResourceId'] || `${productCode}:${usageType || 'shared'}`,
    ResourceName: row['product/instanceType'] ? `${productCode} (${row['product/instanceType']})` : (row['lineItem/ResourceId'] || productCode),
    RegionName: row['product/region'] || row.Region || 'us-east-1',
    SubAccountId: row['lineItem/UsageAccountId'] || 'aws-prod',
    BilledCost: unblended,
    EffectiveCost: effective,
    PricingQuantity: row['lineItem/UsageAmount'] || 1,
    PricingUnit: row['pricing/unit'] || 'Hrs',
    Tags: tags
  }, 'aws-cur');
}

/**
 * Exact integer micro-dollar calculation for LLM tokens and GPU compute seconds.
 * Formula: ratePer1MUsd * tokens = Exact micro-dollars!
 * Notice: $1.00 per 1,000,000 tokens = $0.000001 per token = 1 micro-dollar per token!
 */
function calculateAiUsageMicros(usage, modelRates) {
  const model = String(usage.model || usage.aiModel || 'gpt-4o').trim();
  const rate = modelRates[model];
  if (!rate) {
    throw new Error(`Unknown AI model "${model}". Register its rate card first.`);
  }
  const inputTokens = Math.max(0, Math.trunc(Number(usage.inputTokens) || 0));
  const cachedInputTokens = Math.max(0, Math.trunc(Number(usage.cachedInputTokens) || 0));
  const outputTokens = Math.max(0, Math.trunc(Number(usage.outputTokens) || 0));
  const reasoningTokens = Math.max(0, Math.trunc(Number(usage.reasoningTokens) || 0));
  const gpuSeconds = Math.max(0, Number(usage.gpuSeconds) || 0);

  // Convert per-1M USD rate into micro-dollars per 1M tokens (exact integer scaled by 1e6 -> per token = ratePer1MUsd micros)
  // Using BigInt / exact scaled integer: (tokens * round(ratePer1MUsd * 10000)) / 10000
  const calcTokenMicros = (tokens, ratePer1MUsd) => {
    if (!tokens || !ratePer1MUsd) return 0;
    const scaledRate = Math.round(Number(ratePer1MUsd) * 10000); // 1e-4 precision on $/1M
    return Math.round((tokens * scaledRate) / 10000);
  };

  const inputMicros = calcTokenMicros(inputTokens, rate.inputPer1MUsd);
  const cachedMicros = calcTokenMicros(cachedInputTokens, rate.cachedInputPer1MUsd);
  const outputMicros = calcTokenMicros(outputTokens, rate.outputPer1MUsd);
  const reasoningMicros = calcTokenMicros(reasoningTokens, rate.reasoningPer1MUsd);
  const gpuMicros = gpuSeconds > 0 && rate.hourlyUsd
    ? Math.round((gpuSeconds / 3600) * rate.hourlyUsd * MICROS_PER_USD)
    : 0;

  const totalMicros = inputMicros + cachedMicros + outputMicros + reasoningMicros + gpuMicros;

  return {
    model,
    provider: rate.provider,
    inputTokens,
    cachedInputTokens,
    outputTokens,
    reasoningTokens,
    gpuSeconds,
    breakdownMicros: {
      inputMicros,
      cachedMicros,
      outputMicros,
      reasoningMicros,
      gpuMicros
    },
    totalMicros
  };
}

function ingestFocusItems(store, { items = null, csv = null, format = 'focus-1.0', actorEmail = 'system' }) {
  let rawRows = [];
  if (typeof csv === 'string' && csv.trim()) {
    rawRows = parseCsv(csv);
  } else if (Array.isArray(items)) {
    rawRows = items;
  } else {
    throw new Error('Provide either "items" array or "csv" text');
  }

  let inserted = 0;
  let duplicatesSkipped = 0;
  let totalInsertedMicros = 0;
  const createdIds = [];

  for (const raw of rawRows) {
    const normalized = format === 'aws-cur'
      ? normalizeAwsCurRow(raw)
      : normalizeFocusRow(raw, format);

    if (store.state.ingestedDedupKeys[normalized.dedupKey]) {
      duplicatesSkipped += 1;
      continue;
    }

    store.state.ingestedDedupKeys[normalized.dedupKey] = normalized.id;
    store.state.costItems.push(normalized);
    createdIds.push(normalized.id);
    inserted += 1;
    totalInsertedMicros += normalized.effectiveCostMicros;
  }

  store.appendAudit({
    action: 'cost.ingested',
    actor: actorEmail,
    resourceType: 'cost_ingest',
    resourceId: createdIds[0] || null,
    details: { format, inserted, duplicatesSkipped, totalInsertedMicros }
  });
  store.save();

  return {
    format,
    received: rawRows.length,
    inserted,
    duplicatesSkipped,
    totalInsertedMicros,
    createdIds
  };
}

function ingestAiUsageEvent(store, usage, actorEmail = 'system') {
  const clean = sanitizeObject(usage || {});
  const calc = calculateAiUsageMicros(clean, store.state.aiModelRates);
  const chargeDate = normalizeDateDay(clean.chargeDate || clean.timestamp);
  const tags = parseTagsField(clean.tags);
  if (clean.costCenter) tags.cost_center = String(clean.costCenter);
  if (clean.tenantId) tags.tenant = String(clean.tenantId);
  if (clean.feature) tags.feature = String(clean.feature);
  if (clean.env) tags.env = String(clean.env);
  else if (!tags.env) tags.env = 'prod';
  if (clean.owner) tags.owner = String(clean.owner);
  else if (!tags.owner) tags.owner = 'ai-platform';

  const requestId = clean.requestId || clean.idempotencyKey || '';
  const dedupKey = clean.idempotencyKey
    ? `ai:${clean.idempotencyKey}`
    : sha256Hex(`ai|${chargeDate}|${calc.model}|${clean.tenantId || ''}|${clean.costCenter || ''}|${calc.inputTokens}|${calc.outputTokens}|${calc.gpuSeconds}|${requestId || randomId('req')}`);

  if (store.state.ingestedDedupKeys[dedupKey]) {
    const existingId = store.state.ingestedDedupKeys[dedupKey];
    const existing = store.state.costItems.find((c) => c.id === existingId);
    return { duplicated: true, item: existing, calculation: calc };
  }

  const totalTokens = calc.inputTokens + calc.cachedInputTokens + calc.outputTokens + calc.reasoningTokens;
  const item = {
    id: randomId('cost'),
    dedupKey,
    sourceFormat: 'ai-metering',
    chargeDate,
    provider: calc.provider,
    serviceName: calc.gpuSeconds > 0 ? 'GPU Compute' : 'LLM Inference',
    serviceCategory: 'AI and Machine Learning',
    workloadKind: 'ai',
    resourceId: `ai:${calc.model}:${clean.feature || 'default'}`,
    resourceName: `${calc.model}${clean.feature ? ` (${clean.feature})` : ''}`,
    region: clean.region || 'global-api',
    subAccountId: clean.subAccountId || 'ai-prod',
    billedCostMicros: calc.totalMicros,
    effectiveCostMicros: calc.totalMicros,
    pricingQuantity: calc.gpuSeconds > 0 ? calc.gpuSeconds : totalTokens,
    pricingUnit: calc.gpuSeconds > 0 ? 'Seconds' : 'Tokens',
    aiModel: calc.model,
    aiMetrics: {
      inputTokens: calc.inputTokens,
      cachedInputTokens: calc.cachedInputTokens,
      outputTokens: calc.outputTokens,
      reasoningTokens: calc.reasoningTokens,
      gpuSeconds: calc.gpuSeconds,
      breakdownMicros: calc.breakdownMicros,
      feature: clean.feature || null,
      requestCount: Math.max(1, Math.trunc(Number(clean.requestCount) || 1))
    },
    tags,
    costCenter: clean.costCenter || tags.cost_center || 'ai-platform',
    tenantId: clean.tenantId || tags.tenant || null,
    ingestedAt: new Date().toISOString()
  };

  store.state.ingestedDedupKeys[dedupKey] = item.id;
  store.state.costItems.push(item);
  store.appendAudit({
    action: 'ai.usage.metered',
    actor: actorEmail,
    resourceType: 'cost_item',
    resourceId: item.id,
    details: {
      model: calc.model,
      tenantId: item.tenantId,
      costCenter: item.costCenter,
      totalMicros: calc.totalMicros,
      totalTokens
    }
  });
  store.save();

  return { duplicated: false, item, calculation: calc };
}

module.exports = {
  parseCsv,
  parseTagsField,
  normalizeDateDay,
  normalizeFocusRow,
  normalizeAwsCurRow,
  calculateAiUsageMicros,
  ingestFocusItems,
  ingestAiUsageEvent
};
