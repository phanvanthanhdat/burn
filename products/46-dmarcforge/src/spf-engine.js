'use strict';

const dns = require('node:dns').promises;
const {
  randomId,
  normalizeDomain,
  signEd25519Certificate
} = require('./security');

const DNS_QUERY_MECHANISMS = new Set(['include', 'a', 'mx', 'ptr', 'exists', 'redirect']);

// Built-in well-known ESP SPF records for accurate deterministic offline flattening & evaluation
const DEFAULT_ESP_DNS_DIRECTORY = {
  '_spf.google.com': {
    txt: ['v=spf1 include:_netblocks.google.com include:_netblocks2.google.com include:_netblocks3.google.com ~all']
  },
  '_netblocks.google.com': {
    txt: ['v=spf1 ip4:35.190.247.0/24 ip4:64.233.160.0/19 ip4:66.102.0.0/20 ip4:74.125.0.0/16 ip4:209.85.128.0/17 ~all']
  },
  '_netblocks2.google.com': {
    txt: ['v=spf1 ip6:2001:4860:4000::/36 ip6:2404:6800:4000::/36 ip6:2607:f8b0:4000::/36 ~all']
  },
  '_netblocks3.google.com': {
    txt: ['v=spf1 ip4:172.217.0.0/19 ip4:172.253.0.0/16 ~all']
  },
  'spf.protection.outlook.com': {
    txt: ['v=spf1 ip4:40.92.0.0/15 ip4:40.107.0.0/16 ip4:52.100.0.0/14 ip4:104.47.0.0/17 ip6:2a01:111:f400::/48 -all']
  },
  'sendgrid.net': {
    txt: ['v=spf1 ip4:167.89.0.0/17 ip4:149.72.0.0/16 ip4:198.21.0.0/21 ~all']
  },
  'amazonses.com': {
    txt: ['v=spf1 ip4:54.240.0.0/18 ip4:23.249.208.0/20 ip4:23.251.224.0/19 ~all']
  },
  'spf.mtasv.net': {
    txt: ['v=spf1 ip4:50.31.156.0/24 ip4:104.245.209.192/26 ~all']
  },
  'mailgun.org': {
    txt: ['v=spf1 include:_spf.eu.mailgun.org ip4:69.72.32.0/20 ip4:198.61.254.0/24 ~all']
  },
  '_spf.eu.mailgun.org': {
    txt: ['v=spf1 ip4:141.193.32.0/23 ~all']
  },
  'servers.mcsv.net': {
    txt: ['v=spf1 ip4:198.2.128.0/18 ip4:205.201.128.0/20 ~all']
  },
  'mail.zendesk.com': {
    txt: ['v=spf1 ip4:192.161.144.0/20 ip4:185.12.80.0/22 ~all']
  },
  '_spf.salesforce.com': {
    txt: ['v=spf1 include:_spf1.salesforce.com include:_spf2.salesforce.com ~all']
  },
  '_spf1.salesforce.com': {
    txt: ['v=spf1 ip4:13.111.0.0/16 ip4:136.147.128.0/18 ~all']
  },
  '_spf2.salesforce.com': {
    txt: ['v=spf1 ip4:182.50.78.64/28 ~all']
  },
  'spf.hubspotemail.net': {
    txt: ['v=spf1 include:spf1.hubspotemail.net ip4:199.15.212.0/22 ~all']
  },
  'spf1.hubspotemail.net': {
    txt: ['v=spf1 ip4:54.174.59.0/24 ~all']
  },
  'spf.stripe.com': {
    txt: ['v=spf1 ip4:54.187.205.235/32 ~all']
  }
};

function parseSpfTerms(spfRecord) {
  const raw = String(spfRecord || '').trim();
  if (!/^v=spf1(?:\s|$)/i.test(raw)) {
    return { valid: false, error: 'Record must start with v=spf1', terms: [], raw };
  }
  const tokens = raw.split(/\s+/).slice(1).filter(Boolean);
  const terms = [];
  for (const tok of tokens) {
    if (tok.includes('=')) {
      const idx = tok.indexOf('=');
      const modifier = tok.slice(0, idx).toLowerCase();
      const value = tok.slice(idx + 1);
      terms.push({ kind: 'modifier', qualifier: '+', mechanism: modifier, value, raw: tok });
      continue;
    }
    let qualifier = '+';
    let body = tok;
    if (/^[+\-~?]/.test(tok)) {
      qualifier = tok[0];
      body = tok.slice(1);
    }
    const colonIdx = body.indexOf(':');
    const slashIdx = body.indexOf('/');
    let mechanism;
    let value = '';
    if (colonIdx !== -1) {
      mechanism = body.slice(0, colonIdx).toLowerCase();
      value = body.slice(colonIdx + 1);
    } else if (slashIdx !== -1) {
      mechanism = body.slice(0, slashIdx).toLowerCase();
      value = body.slice(slashIdx);
    } else {
      mechanism = body.toLowerCase();
    }
    terms.push({ kind: 'mechanism', qualifier, mechanism, value, raw: tok });
  }
  return { valid: true, terms, raw };
}

async function resolveSpfTxt(targetDomain, dnsDirectory = {}, allowLiveDns = false) {
  const dom = normalizeDomain(targetDomain);
  const customEntry = dnsDirectory[dom];
  if (customEntry) {
    const txts = Array.isArray(customEntry.txt) ? customEntry.txt : (customEntry.spf ? [customEntry.spf] : []);
    const spf = txts.find((t) => /^v=spf1(?:\s|$)/i.test(String(t)));
    return { found: Boolean(spf), record: spf || null, source: 'workspace_dns_cache', a: customEntry.a || [], mx: customEntry.mx || [] };
  }
  const builtIn = DEFAULT_ESP_DNS_DIRECTORY[dom];
  if (builtIn) {
    const spf = builtIn.txt.find((t) => /^v=spf1(?:\s|$)/i.test(t));
    return { found: Boolean(spf), record: spf || null, source: 'esp_directory', a: builtIn.a || [], mx: builtIn.mx || [] };
  }
  if (allowLiveDns) {
    try {
      const records = await dns.resolveTxt(dom);
      const flat = records.map((chunks) => chunks.join(''));
      const spf = flat.find((t) => /^v=spf1(?:\s|$)/i.test(t));
      return { found: Boolean(spf), record: spf || null, source: 'live_dns', a: [], mx: [] };
    } catch {
      return { found: false, record: null, source: 'live_dns_void', a: [], mx: [] };
    }
  }
  return { found: false, record: null, source: 'void', a: [], mx: [] };
}

/**
 * Recursively analyzes an SPF record per RFC 7208:
 * - Exact 10 DNS-lookup PermError counter
 * - Cycle/loop detection (SPF_INCLUDE_LOOP)
 * - Void lookup counter (max 2 per RFC 7208 §4.6.4)
 * - Deprecated ptr & overly permissive +all/?all detection
 * - 255-byte TXT chunk & 512-byte UDP packet check
 */
async function analyzeSpfRecord(domain, spfRecord, { dnsDirectory = {}, allowLiveDns = false } = {}) {
  const dom = normalizeDomain(domain);
  const parsed = parseSpfTerms(spfRecord);
  const issues = [];
  if (!parsed.valid) {
    issues.push({ severity: 'CRITICAL', code: 'SPF_SYNTAX_INVALID', message: parsed.error });
    return {
      domain: dom,
      rawRecord: spfRecord || '',
      valid: false,
      permError: true,
      dnsLookups: 0,
      maxAllowedLookups: 10,
      voidLookups: 0,
      allQualifier: null,
      ip4Ranges: [],
      ip6Ranges: [],
      tree: [],
      issues,
      byteLength: Buffer.byteLength(String(spfRecord || ''), 'utf8')
    };
  }

  let dnsLookups = 0;
  let voidLookups = 0;
  let loopDetected = false;
  const ip4Set = new Set();
  const ip6Set = new Set();
  const allTerm = parsed.terms.find((t) => t.mechanism === 'all');
  const allQualifier = allTerm ? allTerm.qualifier : null;

  if (!allTerm && !parsed.terms.some((t) => t.mechanism === 'redirect')) {
    issues.push({ severity: 'MEDIUM', code: 'SPF_MISSING_ALL', message: 'SPF record lacks a terminal ~all or -all qualifier' });
  }
  if (allQualifier === '+') {
    issues.push({ severity: 'CRITICAL', code: 'SPF_PLUS_ALL_OPEN_RELAY', message: 'SPF uses +all which authorizes the ENTIRE internet to spoof your domain!' });
  } else if (allQualifier === '?') {
    issues.push({ severity: 'HIGH', code: 'SPF_NEUTRAL_ALL', message: 'SPF uses ?all (Neutral) providing no anti-spoofing protection' });
  }

  const byteLength = Buffer.byteLength(parsed.raw, 'utf8');
  if (byteLength > 255) {
    issues.push({ severity: 'MEDIUM', code: 'SPF_EXCEEDS_255_TXT_CHUNK', message: `SPF string is ${byteLength} bytes (>255); DNS servers require quoted multi-string TXT splitting` });
  }
  if (byteLength > 450) {
    issues.push({ severity: 'HIGH', code: 'SPF_UDP_512_RISK', message: `SPF string is ${byteLength} bytes; risks exceeding 512-byte DNS UDP packet limit` });
  }

  async function walk(currentDomain, terms, ancestors, depth) {
    const nodes = [];
    if (depth > 15) {
      issues.push({ severity: 'CRITICAL', code: 'SPF_MAX_DEPTH_EXCEEDED', message: `Recursive SPF depth exceeded at ${currentDomain}` });
      return nodes;
    }

    for (const term of terms) {
      const mech = term.mechanism;
      if (mech === 'ip4' && term.value) {
        ip4Set.add(term.value);
        nodes.push({ mechanism: 'ip4', value: term.value, lookupCost: 0, qualifier: term.qualifier });
        continue;
      }
      if (mech === 'ip6' && term.value) {
        ip6Set.add(term.value);
        nodes.push({ mechanism: 'ip6', value: term.value, lookupCost: 0, qualifier: term.qualifier });
        continue;
      }
      if (mech === 'all') {
        nodes.push({ mechanism: 'all', value: `${term.qualifier}all`, lookupCost: 0, qualifier: term.qualifier });
        continue;
      }

      if (DNS_QUERY_MECHANISMS.has(mech)) {
        dnsLookups += 1;
        if (mech === 'ptr') {
          issues.push({ severity: 'HIGH', code: 'SPF_DEPRECATED_PTR', message: 'RFC 7208 §5.5 deprecates ptr mechanism due to slow reverse DNS and reliability issues' });
          nodes.push({ mechanism: 'ptr', value: term.value || currentDomain, lookupCost: 1, qualifier: term.qualifier });
          continue;
        }
        if (mech === 'include' || mech === 'redirect') {
          const target = normalizeDomain(term.value);
          if (ancestors.has(target)) {
            loopDetected = true;
            issues.push({
              severity: 'CRITICAL',
              code: 'SPF_INCLUDE_LOOP',
              message: `Circular SPF ${mech} loop detected involving "${target}" (RFC 7208 PermError)`
            });
            nodes.push({ mechanism: mech, value: target, lookupCost: 1, loop: true, children: [] });
            continue;
          }
          const resolved = await resolveSpfTxt(target, dnsDirectory, allowLiveDns);
          if (!resolved.found || !resolved.record) {
            voidLookups += 1;
            issues.push({
              severity: 'HIGH',
              code: 'SPF_VOID_LOOKUP',
              message: `SPF ${mech}:${target} returned no valid v=spf1 TXT record (void lookup #${voidLookups})`
            });
            nodes.push({ mechanism: mech, value: target, lookupCost: 1, void: true, source: resolved.source, children: [] });
            continue;
          }
          const childParsed = parseSpfTerms(resolved.record);
          const nextAncestors = new Set(ancestors);
          nextAncestors.add(target);
          const children = await walk(target, childParsed.terms, nextAncestors, depth + 1);
          nodes.push({
            mechanism: mech,
            value: target,
            lookupCost: 1,
            source: resolved.source,
            record: resolved.record,
            children
          });
          continue;
        }
        if (mech === 'a' || mech === 'mx' || mech === 'exists') {
          const target = normalizeDomain(term.value.split('/')[0] || currentDomain);
          const resolved = await resolveSpfTxt(target, dnsDirectory, false);
          if (mech === 'a' && resolved.a.length) {
            for (const ip of resolved.a) ip4Set.add(ip);
          }
          if (mech === 'mx' && resolved.mx.length) {
            for (const ip of resolved.mx) ip4Set.add(ip);
          }
          nodes.push({ mechanism: mech, value: target, lookupCost: 1, qualifier: term.qualifier });
        }
      }
    }
    return nodes;
  }

  const rootAncestors = new Set([dom]);
  const tree = await walk(dom, parsed.terms, rootAncestors, 0);

  if (dnsLookups > 10) {
    issues.push({
      severity: 'CRITICAL',
      code: 'SPF_PERMERROR_10_LOOKUP_LIMIT',
      message: `SPF requires ${dnsLookups} DNS lookups (RFC 7208 hard max is 10) -> Mailboxes will fail with PermError!`
    });
  }
  if (voidLookups > 2) {
    issues.push({
      severity: 'CRITICAL',
      code: 'SPF_VOID_LOOKUP_LIMIT',
      message: `SPF triggered ${voidLookups} void DNS lookups (RFC 7208 §4.6.4 max is 2)`
    });
  }

  const permError = dnsLookups > 10 || voidLookups > 2 || loopDetected || !parsed.valid;
  return {
    domain: dom,
    rawRecord: parsed.raw,
    valid: !permError && allQualifier !== '+',
    permError,
    loopDetected,
    dnsLookups,
    maxAllowedLookups: 10,
    lookupsRemaining: Math.max(0, 10 - dnsLookups),
    voidLookups,
    allQualifier,
    ip4Ranges: Array.from(ip4Set).sort(),
    ip6Ranges: Array.from(ip6Set).sort(),
    tree,
    issues,
    byteLength
  };
}

function splitDnsTxtChunks(record, maxChunkLen = 255) {
  const chunks = [];
  for (let i = 0; i < record.length; i += maxChunkLen) {
    chunks.push(record.slice(i, i + maxChunkLen));
  }
  return chunks;
}

/**
 * Compiles an SPF record tree into a 0-lookup flattened v=spf1 record + DNS TXT chunks + Ed25519 DMSP1 certificate.
 */
async function flattenSpfRecord(store, domainObj, { qualifier = null, applyToDomain = false, actorEmail = 'system' } = {}) {
  const analysis = await analyzeSpfRecord(domainObj.domain, domainObj.spfRecord, {
    dnsDirectory: store.state.dnsDirectory || {},
    allowLiveDns: false
  });

  const finalQualifier = qualifier || (analysis.allQualifier === '-' || analysis.allQualifier === '~' ? analysis.allQualifier : '~');
  const tokens = ['v=spf1'];
  for (const ip4 of analysis.ip4Ranges) {
    tokens.push(`ip4:${ip4}`);
  }
  for (const ip6 of analysis.ip6Ranges) {
    tokens.push(`ip6:${ip6}`);
  }
  tokens.push(`${finalQualifier}all`);

  const flattenedRecord = tokens.join(' ');
  const flattenedAnalysis = await analyzeSpfRecord(domainObj.domain, flattenedRecord, {
    dnsDirectory: store.state.dnsDirectory || {},
    allowLiveDns: false
  });

  const txtChunks = splitDnsTxtChunks(flattenedRecord, 255);
  const dnsZoneValue = txtChunks.map((c) => `"${c}"`).join(' ');

  if (applyToDomain) {
    domainObj.previousSpfRecord = domainObj.spfRecord;
    domainObj.spfRecord = flattenedRecord;
    domainObj.spfFlattenedAt = new Date().toISOString();
    domainObj.updatedAt = new Date().toISOString();
  }

  const signingKey = store.getActiveSigningKey();
  const cert = signEd25519Certificate('DMSP1', {
    workspaceId: store.state.workspace.id,
    domain: domainObj.domain,
    beforeLookups: analysis.dnsLookups,
    afterLookups: flattenedAnalysis.dnsLookups,
    lookupReduction: Math.max(0, analysis.dnsLookups - flattenedAnalysis.dnsLookups),
    ip4Count: analysis.ip4Ranges.length,
    ip6Count: analysis.ip6Ranges.length,
    flattenedRecord,
    appliedToDomain: Boolean(applyToDomain),
    issuedBy: actorEmail
  }, signingKey);

  store.state.certificates.push({
    id: cert.certId,
    certType: 'DMSP1',
    domain: domainObj.domain,
    kid: cert.kid,
    token: cert.token,
    payload: cert.payload,
    issuedAt: cert.issuedAt
  });

  store.appendAudit({
    action: applyToDomain ? 'spf.flattened.applied' : 'spf.flattened.previewed',
    actor: actorEmail,
    resourceType: 'domain',
    resourceId: domainObj.id,
    details: {
      domain: domainObj.domain,
      beforeLookups: analysis.dnsLookups,
      afterLookups: flattenedAnalysis.dnsLookups,
      ip4Count: analysis.ip4Ranges.length,
      ip6Count: analysis.ip6Ranges.length,
      certId: cert.certId
    }
  });
  store.save();

  return {
    domain: domainObj.domain,
    before: {
      record: analysis.rawRecord,
      dnsLookups: analysis.dnsLookups,
      permError: analysis.permError,
      issues: analysis.issues
    },
    after: {
      record: flattenedRecord,
      dnsLookups: flattenedAnalysis.dnsLookups,
      permError: flattenedAnalysis.permError,
      byteLength: Buffer.byteLength(flattenedRecord, 'utf8'),
      txtChunks,
      dnsZoneLine: `${domainObj.domain}. 300 IN TXT ${dnsZoneValue}`
    },
    lookupReduction: Math.max(0, analysis.dnsLookups - flattenedAnalysis.dnsLookups),
    appliedToDomain: Boolean(applyToDomain),
    certificate: cert
  };
}

module.exports = {
  DEFAULT_ESP_DNS_DIRECTORY,
  parseSpfTerms,
  analyzeSpfRecord,
  flattenSpfRecord,
  splitDnsTxtChunks
};
