'use strict';

const {
  sha256Hex,
  canonicalJson,
  sanitizeObject,
  parseSemver,
  isMajorBump
} = require('./security');

const HTTP_METHODS = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'trace'];

function unescapeJsonPointerSegment(seg) {
  return String(seg).replace(/~1/g, '/').replace(/~0/g, '~');
}

function resolveJsonPointer(root, ref) {
  if (typeof ref !== 'string' || !ref.startsWith('#/')) return null;
  const parts = ref.slice(2).split('/').map(unescapeJsonPointerSegment);
  let cur = root;
  for (const part of parts) {
    if (!cur || typeof cur !== 'object' || !(part in cur)) return null;
    cur = cur[part];
  }
  return cur;
}

/**
 * Cycle-safe recursive internal $ref dereferencer for OpenAPI 3.x & JSON Schema.
 */
function dereferenceNode(node, root, visitedRefs = new Set(), depth = 0) {
  if (depth > 25 || node === null || node === undefined || typeof node !== 'object') {
    return node;
  }
  if (Array.isArray(node)) {
    return node.map((item) => dereferenceNode(item, root, visitedRefs, depth + 1));
  }
  if (typeof node.$ref === 'string' && node.$ref.startsWith('#/')) {
    const ref = node.$ref;
    if (visitedRefs.has(ref)) {
      return { $circularRef: ref };
    }
    const target = resolveJsonPointer(root, ref);
    if (!target || typeof target !== 'object') {
      return { $unresolvedRef: ref };
    }
    const nextVisited = new Set(visitedRefs);
    nextVisited.add(ref);
    const resolved = dereferenceNode(target, root, nextVisited, depth + 1);
    const siblings = {};
    for (const [k, v] of Object.entries(node)) {
      if (k !== '$ref') siblings[k] = dereferenceNode(v, root, nextVisited, depth + 1);
    }
    return Object.keys(siblings).length > 0 && resolved && typeof resolved === 'object'
      ? { ...resolved, ...siblings }
      : resolved;
  }
  const out = {};
  for (const [k, v] of Object.entries(node)) {
    out[k] = dereferenceNode(v, root, visitedRefs, depth + 1);
  }
  return out;
}

function normalizeSchemaTypes(schema) {
  if (!schema || typeof schema !== 'object') return { types: [], nullable: false };
  let nullable = Boolean(schema.nullable);
  let types = [];
  if (Array.isArray(schema.type)) {
    for (const t of schema.type) {
      if (t === 'null') nullable = true;
      else types.push(String(t));
    }
  } else if (typeof schema.type === 'string') {
    if (schema.type === 'null') nullable = true;
    else types.push(schema.type);
  } else if (schema.properties) {
    types.push('object');
  } else if (schema.items) {
    types.push('array');
  }
  types = Array.from(new Set(types)).sort();
  return { types, nullable };
}

/**
 * Merges top-level allOf schemas into a flat effective schema view for deterministic comparison.
 */
function flattenSchema(schema) {
  if (!schema || typeof schema !== 'object') return null;
  if (!Array.isArray(schema.allOf) || schema.allOf.length === 0) return schema;
  const merged = { ...schema };
  delete merged.allOf;
  const properties = { ...(schema.properties || {}) };
  const required = new Set(Array.isArray(schema.required) ? schema.required : []);
  for (const sub of schema.allOf) {
    const flatSub = flattenSchema(sub);
    if (!flatSub || typeof flatSub !== 'object') continue;
    if (!merged.type && flatSub.type) merged.type = flatSub.type;
    if (!merged.format && flatSub.format) merged.format = flatSub.format;
    if (flatSub.properties && typeof flatSub.properties === 'object') {
      Object.assign(properties, flatSub.properties);
    }
    if (Array.isArray(flatSub.required)) {
      for (const r of flatSub.required) required.add(r);
    }
    for (const k of ['minimum', 'maximum', 'minLength', 'maxLength', 'pattern', 'additionalProperties', 'nullable', 'enum']) {
      if (merged[k] === undefined && flatSub[k] !== undefined) merged[k] = flatSub[k];
    }
  }
  if (Object.keys(properties).length > 0) merged.properties = properties;
  if (required.size > 0) merged.required = Array.from(required).sort();
  return merged;
}

function detectSpecFormat(spec) {
  if (!spec || typeof spec !== 'object' || Array.isArray(spec)) {
    const err = new Error('Contract spec must be a JSON object (OpenAPI 3.x or JSON Schema)');
    err.status = 400;
    err.code = 'SPEC_INVALID_JSON_OBJECT';
    throw err;
  }
  if (typeof spec.openapi === 'string') {
    if (!/^3\.\d+\.\d+/.test(spec.openapi.trim())) {
      const err = new Error(`Unsupported OpenAPI version "${spec.openapi}". Expected 3.0.x or 3.1.x`);
      err.status = 400;
      err.code = 'OPENAPI_VERSION_UNSUPPORTED';
      throw err;
    }
    return 'openapi';
  }
  if (spec.paths && typeof spec.paths === 'object') {
    return 'openapi';
  }
  if (spec.$schema || spec.type || spec.properties || spec.$defs || spec.definitions) {
    return 'json_schema';
  }
  const err = new Error('Unable to detect OpenAPI 3.x or JSON Schema structure');
  err.status = 400;
  err.code = 'SPEC_FORMAT_UNRECOGNIZED';
  throw err;
}

function normalizeSpecInput(rawSpec) {
  let parsed = rawSpec;
  if (typeof rawSpec === 'string') {
    try {
      parsed = JSON.parse(rawSpec);
    } catch (e) {
      const err = new Error(`Contract spec is not valid JSON: ${e.message}`);
      err.status = 400;
      err.code = 'SPEC_PARSE_ERROR';
      throw err;
    }
  }
  const clean = sanitizeObject(parsed);
  const format = detectSpecFormat(clean);
  const resolved = dereferenceNode(clean, clean);
  const canonicalFingerprint = sha256Hex(canonicalJson(clean));

  const endpoints = [];
  if (format === 'openapi') {
    const globalSecurity = Array.isArray(resolved.security) ? resolved.security : [];
    const pathsObj = resolved.paths && typeof resolved.paths === 'object' ? resolved.paths : {};
    for (const pathKey of Object.keys(pathsObj).sort()) {
      const pathItem = pathsObj[pathKey];
      if (!pathItem || typeof pathItem !== 'object') continue;
      const pathLevelParams = Array.isArray(pathItem.parameters) ? pathItem.parameters : [];
      for (const method of HTTP_METHODS) {
        const op = pathItem[method];
        if (!op || typeof op !== 'object') continue;
        const opParams = Array.isArray(op.parameters) ? op.parameters : [];
        const paramMap = new Map();
        for (const p of [...pathLevelParams, ...opParams]) {
          if (p && p.name && p.in) {
            paramMap.set(`${p.in}:${p.name}`, p);
          }
        }
        const effectiveSecurity = op.security !== undefined ? op.security : globalSecurity;
        endpoints.push({
          key: `${method.toUpperCase()} ${pathKey}`,
          method: method.toUpperCase(),
          path: pathKey,
          operationId: op.operationId || null,
          summary: op.summary || '',
          deprecated: Boolean(op.deprecated),
          parameters: Array.from(paramMap.values()),
          requestBody: op.requestBody || null,
          responses: op.responses || {},
          security: Array.isArray(effectiveSecurity) ? effectiveSecurity : []
        });
      }
    }
  }

  return {
    format,
    spec: clean,
    resolved,
    canonicalFingerprint,
    title: format === 'openapi' ? (clean.info && clean.info.title ? String(clean.info.title) : 'Untitled OpenAPI') : String(clean.title || clean.$id || 'Untitled JSON Schema'),
    specVersion: format === 'openapi' ? (clean.info && clean.info.version ? String(clean.info.version) : null) : (clean.version ? String(clean.version) : null),
    endpointCount: endpoints.length,
    endpoints
  };
}

function makeChange({ rule, severity, endpoint, location, message, before = null, after = null }) {
  return {
    rule,
    severity, // BREAKING | DANGEROUS | NON_BREAKING
    endpoint: endpoint || '$schema',
    location,
    message,
    before,
    after
  };
}

/**
 * Recursive type-theory aware JSON Schema AST differ.
 * direction === 'request' (contravariant: narrowing breaks callers)
 * direction === 'response' (covariant: removing/widening-unexpected breaks callers)
 */
function diffSchemaTrees(baseRaw, targetRaw, { direction, endpoint, pathPrefix, changes, depth = 0 }) {
  if (depth > 20) return;
  const base = flattenSchema(baseRaw);
  const target = flattenSchema(targetRaw);

  if (!base && !target) return;
  if (base && base.$circularRef && target && target.$circularRef) return;
  if (!base && target) {
    changes.push(makeChange({
      rule: direction === 'request' ? 'REQUEST_SCHEMA_ADDED' : 'RESPONSE_SCHEMA_ADDED',
      severity: 'NON_BREAKING',
      endpoint,
      location: pathPrefix,
      message: `${direction} schema added at ${pathPrefix}`
    }));
    return;
  }
  if (base && !target) {
    changes.push(makeChange({
      rule: direction === 'request' ? 'REQUEST_SCHEMA_REMOVED' : 'RESPONSE_SCHEMA_REMOVED',
      severity: direction === 'response' ? 'BREAKING' : 'NON_BREAKING',
      endpoint,
      location: pathPrefix,
      message: `${direction} schema removed at ${pathPrefix}`
    }));
    return;
  }

  const baseType = normalizeSchemaTypes(base);
  const targetType = normalizeSchemaTypes(target);

  // 1. Type compatibility check
  if (baseType.types.length > 0 && targetType.types.length > 0) {
    const baseSet = new Set(baseType.types);
    const targetSet = new Set(targetType.types);
    const removedTypes = baseType.types.filter((t) => !targetSet.has(t));
    const addedTypes = targetType.types.filter((t) => !baseSet.has(t));

    // Special safe widening: integer -> number in request is non-breaking, number -> integer is breaking
    const safeIntToNumRequest =
      direction === 'request' &&
      removedTypes.length === 1 &&
      removedTypes[0] === 'integer' &&
      targetSet.has('number');

    const safeIntToNumResponse =
      direction === 'response' &&
      removedTypes.length === 1 &&
      removedTypes[0] === 'number' &&
      targetSet.has('integer');

    if (direction === 'request' && removedTypes.length > 0 && !safeIntToNumRequest) {
      changes.push(makeChange({
        rule: 'REQUEST_SCHEMA_NARROWED',
        severity: 'BREAKING',
        endpoint,
        location: pathPrefix,
        message: `Request type changed incompatibly from [${baseType.types.join('|')}] to [${targetType.types.join('|')}]`,
        before: baseType.types,
        after: targetType.types
      }));
      return;
    }

    if (direction === 'response' && ((removedTypes.length > 0 && !safeIntToNumResponse) || addedTypes.length > 0)) {
      // Adding an extra union type in response (e.g. string -> string|integer) can break strict deserializers
      const isOnlyNarrowInt = safeIntToNumResponse && addedTypes.length === 1 && addedTypes[0] === 'integer';
      if (!isOnlyNarrowInt) {
        changes.push(makeChange({
          rule: 'RESPONSE_SCHEMA_INCOMPATIBLE',
          severity: 'BREAKING',
          endpoint,
          location: pathPrefix,
          message: `Response type changed incompatibly from [${baseType.types.join('|')}] to [${targetType.types.join('|')}]`,
          before: baseType.types,
          after: targetType.types
        }));
        return;
      }
    }
  }

  // 2. Nullability variance
  if (baseType.nullable !== targetType.nullable) {
    if (direction === 'request' && baseType.nullable && !targetType.nullable) {
      changes.push(makeChange({
        rule: 'REQUEST_SCHEMA_NARROWED',
        severity: 'BREAKING',
        endpoint,
        location: pathPrefix,
        message: `Request field at ${pathPrefix} is no longer nullable`,
        before: true,
        after: false
      }));
    } else if (direction === 'response' && !baseType.nullable && targetType.nullable) {
      changes.push(makeChange({
        rule: 'RESPONSE_SCHEMA_INCOMPATIBLE',
        severity: 'BREAKING',
        endpoint,
        location: pathPrefix,
        message: `Response field at ${pathPrefix} became nullable (may cause null-pointer errors in typed clients)`,
        before: false,
        after: true
      }));
    } else {
      changes.push(makeChange({
        rule: direction === 'request' ? 'REQUEST_SCHEMA_WIDENED' : 'RESPONSE_SCHEMA_TIGHTENED',
        severity: 'NON_BREAKING',
        endpoint,
        location: pathPrefix,
        message: `Nullability safely updated (${baseType.nullable} -> ${targetType.nullable}) at ${pathPrefix}`,
        before: baseType.nullable,
        after: targetType.nullable
      }));
    }
  }

  // 3. Format changes
  if (base.format !== target.format) {
    if (direction === 'request' && target.format) {
      changes.push(makeChange({
        rule: 'REQUEST_SCHEMA_NARROWED',
        severity: 'BREAKING',
        endpoint,
        location: pathPrefix,
        message: `Request format tightened from "${base.format || 'none'}" to "${target.format}"`,
        before: base.format || null,
        after: target.format
      }));
    } else if (direction === 'response' && base.format) {
      changes.push(makeChange({
        rule: 'RESPONSE_SCHEMA_INCOMPATIBLE',
        severity: 'BREAKING',
        endpoint,
        location: pathPrefix,
        message: `Response format changed from "${base.format}" to "${target.format || 'none'}"`,
        before: base.format,
        after: target.format || null
      }));
    }
  }

  // 4. Enum variance
  if (Array.isArray(base.enum) || Array.isArray(target.enum)) {
    const baseEnum = Array.isArray(base.enum) ? base.enum.map(String) : null;
    const targetEnum = Array.isArray(target.enum) ? target.enum.map(String) : null;
    if (direction === 'request') {
      if (!baseEnum && targetEnum) {
        changes.push(makeChange({
          rule: 'REQUEST_SCHEMA_NARROWED',
          severity: 'BREAKING',
          endpoint,
          location: pathPrefix,
          message: `Request field restricted to enum [${targetEnum.join(', ')}]`,
          before: 'unrestricted',
          after: targetEnum
        }));
      } else if (baseEnum && targetEnum) {
        const removed = baseEnum.filter((v) => !targetEnum.includes(v));
        const added = targetEnum.filter((v) => !baseEnum.includes(v));
        if (removed.length > 0) {
          changes.push(makeChange({
            rule: 'REQUEST_SCHEMA_NARROWED',
            severity: 'BREAKING',
            endpoint,
            location: pathPrefix,
            message: `Removed allowed request enum values: [${removed.join(', ')}]`,
            before: baseEnum,
            after: targetEnum
          }));
        }
        if (added.length > 0) {
          changes.push(makeChange({
            rule: 'REQUEST_SCHEMA_WIDENED',
            severity: 'NON_BREAKING',
            endpoint,
            location: pathPrefix,
            message: `Added allowed request enum values: [${added.join(', ')}]`,
            before: baseEnum,
            after: targetEnum
          }));
        }
      }
    } else {
      // Response enum: adding new values can break exhaustive switch/enum clients
      if (baseEnum && !targetEnum) {
        changes.push(makeChange({
          rule: 'RESPONSE_SCHEMA_INCOMPATIBLE',
          severity: 'BREAKING',
          endpoint,
          location: pathPrefix,
          message: `Response enum constraint removed (arbitrary values may break strict enum clients)`,
          before: baseEnum,
          after: 'unrestricted'
        }));
      } else if (baseEnum && targetEnum) {
        const added = targetEnum.filter((v) => !baseEnum.includes(v));
        if (added.length > 0) {
          changes.push(makeChange({
            rule: 'RESPONSE_SCHEMA_INCOMPATIBLE',
            severity: 'BREAKING',
            endpoint,
            location: pathPrefix,
            message: `Added new response enum values [${added.join(', ')}] (breaks strict client enum parsers)`,
            before: baseEnum,
            after: targetEnum
          }));
        }
      }
    }
  }

  // 5. Numeric & string constraint tightening (Request)
  if (direction === 'request') {
    if (typeof target.minLength === 'number' && (typeof base.minLength !== 'number' || target.minLength > base.minLength)) {
      changes.push(makeChange({
        rule: 'REQUEST_SCHEMA_NARROWED',
        severity: 'BREAKING',
        endpoint,
        location: pathPrefix,
        message: `Request minLength increased (${base.minLength ?? 'none'} -> ${target.minLength})`,
        before: base.minLength ?? null,
        after: target.minLength
      }));
    }
    if (typeof target.maxLength === 'number' && (typeof base.maxLength !== 'number' || target.maxLength < base.maxLength)) {
      changes.push(makeChange({
        rule: 'REQUEST_SCHEMA_NARROWED',
        severity: 'BREAKING',
        endpoint,
        location: pathPrefix,
        message: `Request maxLength decreased (${base.maxLength ?? 'none'} -> ${target.maxLength})`,
        before: base.maxLength ?? null,
        after: target.maxLength
      }));
    }
    if (typeof target.minimum === 'number' && (typeof base.minimum !== 'number' || target.minimum > base.minimum)) {
      changes.push(makeChange({
        rule: 'REQUEST_SCHEMA_NARROWED',
        severity: 'BREAKING',
        endpoint,
        location: pathPrefix,
        message: `Request minimum increased (${base.minimum ?? 'none'} -> ${target.minimum})`,
        before: base.minimum ?? null,
        after: target.minimum
      }));
    }
    if (typeof target.maximum === 'number' && (typeof base.maximum !== 'number' || target.maximum < base.maximum)) {
      changes.push(makeChange({
        rule: 'REQUEST_SCHEMA_NARROWED',
        severity: 'BREAKING',
        endpoint,
        location: pathPrefix,
        message: `Request maximum decreased (${base.maximum ?? 'none'} -> ${target.maximum})`,
        before: base.maximum ?? null,
        after: target.maximum
      }));
    }
    if (target.pattern && target.pattern !== base.pattern) {
      changes.push(makeChange({
        rule: 'REQUEST_SCHEMA_NARROWED',
        severity: 'BREAKING',
        endpoint,
        location: pathPrefix,
        message: `Request regex pattern changed/added (${base.pattern || 'none'} -> ${target.pattern})`,
        before: base.pattern || null,
        after: target.pattern
      }));
    }
    if (base.additionalProperties !== false && target.additionalProperties === false) {
      changes.push(makeChange({
        rule: 'REQUEST_SCHEMA_NARROWED',
        severity: 'BREAKING',
        endpoint,
        location: pathPrefix,
        message: `Request additionalProperties tightened to false at ${pathPrefix}`,
        before: base.additionalProperties ?? true,
        after: false
      }));
    }
  }

  // 6. Object properties & required arrays
  const baseProps = base.properties && typeof base.properties === 'object' ? base.properties : {};
  const targetProps = target.properties && typeof target.properties === 'object' ? target.properties : {};
  const baseReq = new Set(Array.isArray(base.required) ? base.required : []);
  const targetReq = new Set(Array.isArray(target.required) ? target.required : []);
  const allPropNames = Array.from(new Set([...Object.keys(baseProps), ...Object.keys(targetProps)])).sort();

  for (const prop of allPropNames) {
    const childPath = `${pathPrefix}.${prop}`;
    const inBase = Object.prototype.hasOwnProperty.call(baseProps, prop);
    const inTarget = Object.prototype.hasOwnProperty.call(targetProps, prop);
    const wasReq = baseReq.has(prop);
    const isReq = targetReq.has(prop);

    if (inBase && !inTarget) {
      changes.push(makeChange({
        rule: direction === 'request' ? 'REQUEST_PROPERTY_REMOVED' : 'RESPONSE_PROPERTY_REMOVED',
        severity: 'BREAKING',
        endpoint,
        location: childPath,
        message: `${direction === 'request' ? 'Request' : 'Response'} property "${prop}" removed`,
        before: baseProps[prop].type || 'object',
        after: null
      }));
      continue;
    }
    if (!inBase && inTarget) {
      if (direction === 'request') {
        if (isReq) {
          changes.push(makeChange({
            rule: 'REQUEST_PROPERTY_REQUIRED_ADDED',
            severity: 'BREAKING',
            endpoint,
            location: childPath,
            message: `New required request property "${prop}" added`,
            before: null,
            after: targetProps[prop].type || 'object'
          }));
        } else {
          changes.push(makeChange({
            rule: 'REQUEST_PROPERTY_OPTIONAL_ADDED',
            severity: 'NON_BREAKING',
            endpoint,
            location: childPath,
            message: `Optional request property "${prop}" added`
          }));
        }
      } else {
        changes.push(makeChange({
          rule: 'RESPONSE_PROPERTY_ADDED',
          severity: 'NON_BREAKING',
          endpoint,
          location: childPath,
          message: `Response property "${prop}" added`
        }));
      }
      continue;
    }

    // Both exist: check required transitions
    if (direction === 'request' && !wasReq && isReq) {
      changes.push(makeChange({
        rule: 'REQUEST_PROPERTY_REQUIRED_ADDED',
        severity: 'BREAKING',
        endpoint,
        location: childPath,
        message: `Existing optional request property "${prop}" became required`,
        before: false,
        after: true
      }));
    } else if (direction === 'response' && wasReq && !isReq) {
      changes.push(makeChange({
        rule: 'RESPONSE_PROPERTY_BECAME_OPTIONAL',
        severity: 'DANGEROUS',
        endpoint,
        location: childPath,
        message: `Guaranteed required response property "${prop}" became optional`,
        before: true,
        after: false
      }));
    }

    diffSchemaTrees(baseProps[prop], targetProps[prop], {
      direction,
      endpoint,
      pathPrefix: childPath,
      changes,
      depth: depth + 1
    });
  }

  // 7. Array items recursion
  if (base.items || target.items) {
    diffSchemaTrees(base.items, target.items, {
      direction,
      endpoint,
      pathPrefix: `${pathPrefix}[]`,
      changes,
      depth: depth + 1
    });
  }
}

function securitySchemeKey(secList) {
  if (!Array.isArray(secList) || secList.length === 0) return [];
  return secList.map((item) => Object.keys(item || {}).sort().join('+')).filter(Boolean).sort();
}

/**
 * Spectral-style deterministic OpenAPI & JSON-Schema Governance Linter.
 */
function lintContract(normalized) {
  const issues = [];
  let score = 100;

  if (normalized.format === 'openapi') {
    const spec = normalized.spec;
    const servers = Array.isArray(spec.servers) ? spec.servers : [];
    if (servers.length === 0) {
      issues.push({ rule: 'OAS_SERVERS_DEFINED', severity: 'WARNING', location: 'servers', message: 'No servers[] block defined in OpenAPI spec' });
      score -= 5;
    } else {
      for (const s of servers) {
        if (s && typeof s.url === 'string' && s.url.startsWith('http://') && !s.url.includes('localhost')) {
          issues.push({ rule: 'OAS_HTTPS_REQUIRED', severity: 'ERROR', location: `servers[${s.url}]`, message: `Non-HTTPS server URL "${s.url}" violates transport governance` });
          score -= 10;
        }
      }
    }

    for (const ep of normalized.endpoints) {
      if (!ep.operationId) {
        issues.push({ rule: 'OAS_OPERATION_ID_REQUIRED', severity: 'WARNING', location: ep.key, message: `Operation ${ep.key} is missing operationId (breaks SDK codegen)` });
        score -= 4;
      }
      const isMutating = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(ep.method);
      if (isMutating && ep.security.length === 0) {
        issues.push({ rule: 'OAS_MUTATING_AUTH_REQUIRED', severity: 'ERROR', location: ep.key, message: `Mutating endpoint ${ep.key} has no security scheme requirement` });
        score -= 12;
      }
      const respCodes = Object.keys(ep.responses || {});
      const hasSuccess = respCodes.some((c) => /^2\d\d$/.test(c));
      const hasError = respCodes.some((c) => /^[45]\d\d$/.test(c) || c === 'default');
      if (!hasSuccess) {
        issues.push({ rule: 'OAS_SUCCESS_RESPONSE_REQUIRED', severity: 'ERROR', location: ep.key, message: `Endpoint ${ep.key} defines no 2xx response` });
        score -= 8;
      }
      if (!hasError) {
        issues.push({ rule: 'OAS_ERROR_RESPONSE_REQUIRED', severity: 'WARNING', location: ep.key, message: `Endpoint ${ep.key} defines no 4xx/5xx error response schema` });
        score -= 3;
      }
    }
  } else {
    const spec = normalized.spec;
    if (!spec.$schema) {
      issues.push({ rule: 'JSONSCHEMA_DIALECT_MISSING', severity: 'WARNING', location: '$schema', message: 'Standalone JSON Schema should declare explicit $schema dialect' });
      score -= 6;
    }
    if (!spec.title) {
      issues.push({ rule: 'JSONSCHEMA_TITLE_MISSING', severity: 'WARNING', location: 'title', message: 'Standalone JSON Schema should declare title metadata' });
      score -= 4;
    }
  }

  score = Math.max(0, Math.min(100, score));
  const grade = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 55 ? 'D' : 'F';
  return {
    score,
    grade,
    errorCount: issues.filter((i) => i.severity === 'ERROR').length,
    warningCount: issues.filter((i) => i.severity === 'WARNING').length,
    issues
  };
}

/**
 * Deterministic AST Breaking-Change Differ for OpenAPI 3.x & JSON Schema contracts.
 */
function diffContracts(baseSpecRaw, targetSpecRaw, { baseVersion = null, targetVersion = null } = {}) {
  const baseNorm = normalizeSpecInput(baseSpecRaw);
  const targetNorm = normalizeSpecInput(targetSpecRaw);
  const changes = [];

  if (baseNorm.format !== targetNorm.format) {
    changes.push(makeChange({
      rule: 'CONTRACT_FORMAT_CHANGED',
      severity: 'BREAKING',
      endpoint: '$root',
      location: '$root',
      message: `Contract format switched from ${baseNorm.format} to ${targetNorm.format}`,
      before: baseNorm.format,
      after: targetNorm.format
    }));
  } else if (baseNorm.format === 'json_schema') {
    diffSchemaTrees(baseNorm.resolved, targetNorm.resolved, {
      direction: 'request',
      endpoint: '$schema',
      pathPrefix: '$',
      changes
    });
  } else {
    const baseEpMap = new Map(baseNorm.endpoints.map((e) => [e.key, e]));
    const targetEpMap = new Map(targetNorm.endpoints.map((e) => [e.key, e]));
    const allEpKeys = Array.from(new Set([...baseEpMap.keys(), ...targetEpMap.keys()])).sort();

    for (const epKey of allEpKeys) {
      const baseEp = baseEpMap.get(epKey);
      const targetEp = targetEpMap.get(epKey);

      if (baseEp && !targetEp) {
        changes.push(makeChange({
          rule: 'ENDPOINT_REMOVED',
          severity: 'BREAKING',
          endpoint: epKey,
          location: epKey,
          message: `Endpoint ${epKey} was removed`,
          before: epKey,
          after: null
        }));
        continue;
      }
      if (!baseEp && targetEp) {
        changes.push(makeChange({
          rule: 'ENDPOINT_ADDED',
          severity: 'NON_BREAKING',
          endpoint: epKey,
          location: epKey,
          message: `Endpoint ${epKey} was added`
        }));
        continue;
      }

      if (!baseEp.deprecated && targetEp.deprecated) {
        changes.push(makeChange({
          rule: 'ENDPOINT_DEPRECATED',
          severity: 'DANGEROUS',
          endpoint: epKey,
          location: `${epKey}.deprecated`,
          message: `Endpoint ${epKey} marked deprecated (ensure RFC 8594 Sunset schedule is registered)`,
          before: false,
          after: true
        }));
      }

      // Security requirement tightening
      const baseSec = securitySchemeKey(baseEp.security);
      const targetSec = securitySchemeKey(targetEp.security);
      if (baseSec.length === 0 && targetSec.length > 0) {
        changes.push(makeChange({
          rule: 'SECURITY_REQUIREMENT_ADDED',
          severity: 'BREAKING',
          endpoint: epKey,
          location: `${epKey}.security`,
          message: `Endpoint ${epKey} now requires authentication [${targetSec.join(' OR ')}]`,
          before: [],
          after: targetSec
        }));
      } else if (baseSec.length > 0 && targetSec.length > 0) {
        const stillSatisfied = baseSec.some((scheme) => targetSec.includes(scheme));
        if (!stillSatisfied) {
          changes.push(makeChange({
            rule: 'SECURITY_REQUIREMENT_ADDED',
            severity: 'BREAKING',
            endpoint: epKey,
            location: `${epKey}.security`,
            message: `Endpoint ${epKey} replaced authentication schemes [${baseSec.join(', ')}] with [${targetSec.join(', ')}]`,
            before: baseSec,
            after: targetSec
          }));
        }
      }

      // Parameters diff
      const baseParams = new Map(baseEp.parameters.map((p) => [`${p.in}:${p.name}`, p]));
      const targetParams = new Map(targetEp.parameters.map((p) => [`${p.in}:${p.name}`, p]));
      for (const pKey of Array.from(new Set([...baseParams.keys(), ...targetParams.keys()])).sort()) {
        const bp = baseParams.get(pKey);
        const tp = targetParams.get(pKey);
        if (bp && !tp) {
          changes.push(makeChange({
            rule: 'PARAM_REMOVED',
            severity: 'BREAKING',
            endpoint: epKey,
            location: `parameters.${pKey}`,
            message: `Parameter "${bp.name}" (in ${bp.in}) removed from ${epKey}`,
            before: pKey,
            after: null
          }));
          continue;
        }
        if (!bp && tp) {
          if (tp.required) {
            changes.push(makeChange({
              rule: 'PARAM_REQUIRED_ADDED',
              severity: 'BREAKING',
              endpoint: epKey,
              location: `parameters.${pKey}`,
              message: `New required parameter "${tp.name}" (in ${tp.in}) added to ${epKey}`,
              before: null,
              after: pKey
            }));
          } else {
            changes.push(makeChange({
              rule: 'PARAM_OPTIONAL_ADDED',
              severity: 'NON_BREAKING',
              endpoint: epKey,
              location: `parameters.${pKey}`,
              message: `Optional parameter "${tp.name}" (in ${tp.in}) added to ${epKey}`
            }));
          }
          continue;
        }
        if (!bp.required && tp.required) {
          changes.push(makeChange({
            rule: 'PARAM_BECAME_REQUIRED',
            severity: 'BREAKING',
            endpoint: epKey,
            location: `parameters.${pKey}`,
            message: `Optional parameter "${tp.name}" (in ${tp.in}) became required on ${epKey}`,
            before: false,
            after: true
          }));
        }
        diffSchemaTrees(bp.schema, tp.schema, {
          direction: 'request',
          endpoint: epKey,
          pathPrefix: `parameters.${pKey}`,
          changes
        });
      }

      // Request Body diff
      const baseReqBody = baseEp.requestBody;
      const targetReqBody = targetEp.requestBody;
      if ((!baseReqBody || !baseReqBody.required) && targetReqBody && targetReqBody.required) {
        changes.push(makeChange({
          rule: 'REQUEST_BODY_BECAME_REQUIRED',
          severity: 'BREAKING',
          endpoint: epKey,
          location: 'requestBody.required',
          message: `Request body became required on ${epKey}`,
          before: false,
          after: true
        }));
      }
      const baseReqContent = (baseReqBody && baseReqBody.content) || {};
      const targetReqContent = (targetReqBody && targetReqBody.content) || {};
      for (const mediaType of Array.from(new Set([...Object.keys(baseReqContent), ...Object.keys(targetReqContent)])).sort()) {
        const bm = baseReqContent[mediaType];
        const tm = targetReqContent[mediaType];
        if (bm && !tm) {
          changes.push(makeChange({
            rule: 'REQUEST_MEDIA_TYPE_REMOVED',
            severity: 'BREAKING',
            endpoint: epKey,
            location: `requestBody.${mediaType}`,
            message: `Request media type "${mediaType}" removed from ${epKey}`,
            before: mediaType,
            after: null
          }));
          continue;
        }
        if (bm && tm) {
          diffSchemaTrees(bm.schema, tm.schema, {
            direction: 'request',
            endpoint: epKey,
            pathPrefix: `requestBody.${mediaType}`,
            changes
          });
        }
      }

      // Responses diff
      const baseResps = baseEp.responses || {};
      const targetResps = targetEp.responses || {};
      for (const statusCode of Array.from(new Set([...Object.keys(baseResps), ...Object.keys(targetResps)])).sort()) {
        const br = baseResps[statusCode];
        const tr = targetResps[statusCode];
        if (br && !tr) {
          const isSuccess = /^2\d\d$/.test(statusCode);
          changes.push(makeChange({
            rule: 'RESPONSE_STATUS_REMOVED',
            severity: isSuccess ? 'BREAKING' : 'DANGEROUS',
            endpoint: epKey,
            location: `responses.${statusCode}`,
            message: `Response status ${statusCode} removed from ${epKey}`,
            before: statusCode,
            after: null
          }));
          continue;
        }
        if (!br && tr) {
          changes.push(makeChange({
            rule: 'RESPONSE_STATUS_ADDED',
            severity: 'NON_BREAKING',
            endpoint: epKey,
            location: `responses.${statusCode}`,
            message: `Response status ${statusCode} added to ${epKey}`
          }));
          continue;
        }
        const bContent = br.content || {};
        const tContent = tr.content || {};
        for (const mediaType of Array.from(new Set([...Object.keys(bContent), ...Object.keys(tContent)])).sort()) {
          const bm = bContent[mediaType];
          const tm = tContent[mediaType];
          if (bm && !tm) {
            changes.push(makeChange({
              rule: 'RESPONSE_MEDIA_TYPE_REMOVED',
              severity: 'BREAKING',
              endpoint: epKey,
              location: `responses.${statusCode}.${mediaType}`,
              message: `Response media type "${mediaType}" removed for status ${statusCode} on ${epKey}`
            }));
            continue;
          }
          if (bm && tm) {
            diffSchemaTrees(bm.schema, tm.schema, {
              direction: 'response',
              endpoint: epKey,
              pathPrefix: `responses.${statusCode}.${mediaType}`,
              changes
            });
          }
        }
      }
    }
  }

  const breakingChanges = changes.filter((c) => c.severity === 'BREAKING');
  const dangerousChanges = changes.filter((c) => c.severity === 'DANGEROUS');
  const nonBreakingChanges = changes.filter((c) => c.severity === 'NON_BREAKING');

  const recommendedSemverBump =
    breakingChanges.length > 0
      ? 'major'
      : nonBreakingChanges.length > 0 || dangerousChanges.length > 0
        ? 'minor'
        : 'patch';

  const semverViolation = Boolean(
    breakingChanges.length > 0 &&
    baseVersion &&
    targetVersion &&
    parseSemver(baseVersion) &&
    parseSemver(targetVersion) &&
    !isMajorBump(baseVersion, targetVersion)
  );

  const compatibilityScore = Math.max(
    0,
    100 - breakingChanges.length * 22 - dangerousChanges.length * 7
  );
  const riskGrade =
    breakingChanges.length >= 3
      ? 'F'
      : breakingChanges.length >= 1
        ? 'D'
        : dangerousChanges.length >= 2
          ? 'C'
          : dangerousChanges.length === 1
            ? 'B'
            : 'A';

  const affectedEndpoints = Array.from(
    new Set(changes.filter((c) => c.severity !== 'NON_BREAKING').map((c) => c.endpoint))
  ).sort();

  const targetLint = lintContract(targetNorm);

  return {
    format: targetNorm.format,
    baseFingerprint: baseNorm.canonicalFingerprint,
    targetFingerprint: targetNorm.canonicalFingerprint,
    identical: baseNorm.canonicalFingerprint === targetNorm.canonicalFingerprint,
    baseVersion: baseVersion || baseNorm.specVersion,
    targetVersion: targetVersion || targetNorm.specVersion,
    breakingCount: breakingChanges.length,
    dangerousCount: dangerousChanges.length,
    nonBreakingCount: nonBreakingChanges.length,
    totalChanges: changes.length,
    hasBreakingChanges: breakingChanges.length > 0,
    recommendedSemverBump,
    semverViolation,
    compatibilityScore,
    riskGrade,
    affectedEndpoints,
    targetLint,
    changes
  };
}

module.exports = {
  normalizeSpecInput,
  dereferenceNode,
  lintContract,
  diffContracts
};
