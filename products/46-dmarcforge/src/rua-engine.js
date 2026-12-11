'use strict';

const zlib = require('node:zlib');
const {
  randomId,
  sha256Hex,
  sanitizeObject,
  normalizeDomain,
  getOrganizationalDomain
} = require('./security');

const KNOWN_ESP_SIGNATURES = [
  { name: 'Google Workspace', domains: ['google.com', 'googlemail.com', 'gappssmtp.com'], ipPrefixes: ['209.85.', '74.125.', '172.253.'] },
  { name: 'Microsoft 365', domains: ['outlook.com', 'protection.outlook.com', 'onmicrosoft.com'], ipPrefixes: ['40.92.', '40.107.', '52.100.', '104.47.'] },
  { name: 'Amazon SES', domains: ['amazonses.com', 'amazonaws.com'], ipPrefixes: ['54.240.', '23.249.', '23.251.'] },
  { name: 'SendGrid', domains: ['sendgrid.net', 'sendgrid.com'], ipPrefixes: ['167.89.', '149.72.', '198.21.'] },
  { name: 'Postmark', domains: ['mtasv.net', 'postmarkapp.com'], ipPrefixes: ['50.31.156.', '104.245.209.'] },
  { name: 'Mailgun', domains: ['mailgun.org', 'mailgun.net', 'mailgun.com'], ipPrefixes: ['198.61.254.', '69.72.'] },
  { name: 'HubSpot', domains: ['hubspotemail.net', 'hubspot.com', 'hs-send.com'], ipPrefixes: ['199.15.212.', '54.174.59.'] },
  { name: 'Mailchimp', domains: ['mcsv.net', 'rsgsv.net', 'mailchimpapp.net'], ipPrefixes: ['198.2.128.', '205.201.128.'] },
  { name: 'Salesforce', domains: ['salesforce.com', 'exacttarget.com'], ipPrefixes: ['13.111.', '136.147.'] },
  { name: 'Zendesk', domains: ['zendesk.com'], ipPrefixes: ['192.161.144.', '185.12.80.'] },
  { name: 'Stripe', domains: ['stripe.com'], ipPrefixes: ['54.187.205.'] }
];

function decodeXmlEntities(str) {
  return String(str ?? '')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&')
    .trim();
}

function extractFirstTag(xml, tagName) {
  const re = new RegExp(`<${tagName}(?:\\s[^>]*)?>([\\s\\S]*?)</${tagName}>`, 'i');
  const m = re.exec(xml);
  return m ? decodeXmlEntities(m[1]) : '';
}

function extractAllTags(xml, tagName) {
  const re = new RegExp(`<${tagName}(?:\\s[^>]*)?>([\\s\\S]*?)</${tagName}>`, 'gi');
  const out = [];
  let m;
  while ((m = re.exec(xml)) !== null) {
    out.push(m[1]);
  }
  return out;
}

/**
 * Extracts single-entry PKZIP buffer (STORE=0 or DEFLATE=8) using native node:zlib.
 */
function extractSingleZipEntry(buf) {
  if (buf.length < 30 || buf.readUInt32LE(0) !== 0x04034b50) {
    throw new Error('Invalid ZIP local file header signature');
  }
  const compressionMethod = buf.readUInt16LE(8);
  const compressedSize = buf.readUInt32LE(18);
  const fileNameLen = buf.readUInt16LE(26);
  const extraLen = buf.readUInt16LE(28);
  const dataStart = 30 + fileNameLen + extraLen;
  if (dataStart > buf.length) {
    throw new Error('Corrupt ZIP header offsets');
  }
  let dataEnd = compressedSize > 0 ? dataStart + compressedSize : buf.length;
  // Handle data descriptor (flag bit 3) by locating next PK signature if size was 0
  if (compressedSize === 0) {
    const nextSig = buf.indexOf(Buffer.from([0x50, 0x4b]), dataStart);
    if (nextSig > dataStart) dataEnd = nextSig;
  }
  const slice = buf.subarray(dataStart, Math.min(dataEnd, buf.length));
  if (compressionMethod === 0) {
    return slice.toString('utf8');
  }
  if (compressionMethod === 8) {
    return zlib.inflateRawSync(slice).toString('utf8');
  }
  throw new Error(`Unsupported ZIP compression method: ${compressionMethod}`);
}

/**
 * Decodes raw XML, Base64 XML, Gzip (.xml.gz), Zlib Deflate, or PKZIP (.zip) DMARC RUA attachments.
 */
function decodeRuaPayload({ xml = null, payloadBase64 = null, encoding = 'auto' }) {
  if (xml && typeof xml === 'string' && xml.trim().startsWith('<')) {
    return { xmlText: xml.trim(), detectedEncoding: 'xml' };
  }
  const b64 = payloadBase64 || (typeof xml === 'string' ? xml.trim() : '');
  if (!b64) {
    const err = new Error('RUA report requires either xml or payloadBase64');
    err.status = 400;
    err.code = 'RUA_PAYLOAD_REQUIRED';
    throw err;
  }
  const buf = Buffer.from(b64, 'base64');
  if (buf.length < 4) {
    const err = new Error('Decoded RUA payload is empty or too short');
    err.status = 400;
    err.code = 'RUA_PAYLOAD_INVALID';
    throw err;
  }

  // Magic-byte sniffing for gzip (1f 8b), PKZIP (50 4b 03 04), zlib (78 9c / 78 da / 78 01)
  const isGzip = encoding === 'gzip' || (buf[0] === 0x1f && buf[1] === 0x8b);
  const isZip = encoding === 'zip' || (buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04);
  const isZlib = encoding === 'zlib' || (buf[0] === 0x78 && (buf[1] === 0x9c || buf[1] === 0xda || buf[1] === 0x01));

  try {
    if (isGzip) {
      return { xmlText: zlib.gunzipSync(buf).toString('utf8').trim(), detectedEncoding: 'gzip' };
    }
    if (isZip) {
      return { xmlText: extractSingleZipEntry(buf).trim(), detectedEncoding: 'zip' };
    }
    if (isZlib) {
      return { xmlText: zlib.inflateSync(buf).toString('utf8').trim(), detectedEncoding: 'zlib' };
    }
    const text = buf.toString('utf8').trim();
    if (text.startsWith('<')) {
      return { xmlText: text, detectedEncoding: 'base64_xml' };
    }
  } catch (decodeErr) {
    const err = new Error(`Failed to decompress RUA archive: ${decodeErr.message}`);
    err.status = 400;
    err.code = 'RUA_DECOMPRESS_FAILED';
    throw err;
  }

  const err = new Error('Payload is not valid RFC 7489 DMARC XML, gzip, zlib, or zip');
  err.status = 400;
  err.code = 'RUA_FORMAT_UNSUPPORTED';
  throw err;
}

function evaluateAlignment(headerFrom, authDomain, mode = 'r') {
  const h = normalizeDomain(headerFrom);
  const a = normalizeDomain(authDomain);
  if (!h || !a) return false;
  if (mode === 's') {
    return h === a;
  }
  return getOrganizationalDomain(h) === getOrganizationalDomain(a);
}

function identifyEsp({ sourceIp, spfDomain, dkimDomains = [] }) {
  const domainsToCheck = [spfDomain, ...dkimDomains].map(normalizeDomain).filter(Boolean);
  for (const esp of KNOWN_ESP_SIGNATURES) {
    if (domainsToCheck.some((d) => esp.domains.some((ed) => d === ed || d.endsWith(`.${ed}`)))) {
      return esp.name;
    }
    if (sourceIp && esp.ipPrefixes.some((prefix) => String(sourceIp).startsWith(prefix))) {
      return esp.name;
    }
  }
  return 'Unknown / Unverified Source';
}

/**
 * Parses RFC 7489 DMARC RUA <feedback> XML into normalized domain telemetry records.
 */
function parseRuaXml(xmlText, authorizedSenders = []) {
  if (!xmlText || !/<feedback[\s>]/i.test(xmlText)) {
    const err = new Error('XML payload missing RFC 7489 <feedback> root element');
    err.status = 400;
    err.code = 'RUA_XML_INVALID';
    throw err;
  }

  const metaXml = extractFirstTag(xmlText, 'report_metadata');
  const policyXml = extractFirstTag(xmlText, 'policy_published');
  const dateRangeXml = extractFirstTag(metaXml, 'date_range');

  const orgName = extractFirstTag(metaXml, 'org_name') || 'Unknown Reporter';
  const reporterEmail = extractFirstTag(metaXml, 'email') || '';
  const reportId = extractFirstTag(metaXml, 'report_id') || randomId('rua_ext');
  const beginEpoch = Number(extractFirstTag(dateRangeXml, 'begin')) || Math.floor(Date.now() / 1000) - 86400;
  const endEpoch = Number(extractFirstTag(dateRangeXml, 'end')) || Math.floor(Date.now() / 1000);

  const policyPublished = {
    domain: normalizeDomain(extractFirstTag(policyXml, 'domain')),
    adkim: (extractFirstTag(policyXml, 'adkim') || 'r').toLowerCase(),
    aspf: (extractFirstTag(policyXml, 'aspf') || 'r').toLowerCase(),
    p: (extractFirstTag(policyXml, 'p') || 'none').toLowerCase(),
    sp: (extractFirstTag(policyXml, 'sp') || extractFirstTag(policyXml, 'p') || 'none').toLowerCase(),
    pct: Number(extractFirstTag(policyXml, 'pct') || 100)
  };

  if (!policyPublished.domain) {
    const err = new Error('RUA report missing <policy_published><domain>');
    err.status = 400;
    err.code = 'RUA_DOMAIN_MISSING';
    throw err;
  }

  const authorizedSet = new Set((authorizedSenders || []).map((s) => String(s).toLowerCase()));
  const recordBlocks = extractAllTags(xmlText, 'record');
  const records = [];

  let totalMessages = 0;
  let alignedPassMessages = 0;
  let shadowItMessages = 0;
  let spoofingMessages = 0;

  for (const block of recordBlocks) {
    const rowXml = extractFirstTag(block, 'row');
    const polEvalXml = extractFirstTag(rowXml, 'policy_evaluated');
    const identXml = extractFirstTag(block, 'identifiers');
    const authXml = extractFirstTag(block, 'auth_results');

    const sourceIp = extractFirstTag(rowXml, 'source_ip') || '0.0.0.0';
    const count = Math.max(1, Number(extractFirstTag(rowXml, 'count')) || 1);
    const disposition = (extractFirstTag(polEvalXml, 'disposition') || 'none').toLowerCase();
    const evalDkim = (extractFirstTag(polEvalXml, 'dkim') || 'fail').toLowerCase();
    const evalSpf = (extractFirstTag(polEvalXml, 'spf') || 'fail').toLowerCase();
    const reasonType = extractFirstTag(extractFirstTag(polEvalXml, 'reason'), 'type') || null;

    const headerFrom = normalizeDomain(extractFirstTag(identXml, 'header_from') || policyPublished.domain);
    const envelopeFrom = normalizeDomain(extractFirstTag(identXml, 'envelope_from'));

    const dkimBlocks = extractAllTags(authXml, 'dkim');
    const dkimResults = dkimBlocks.map((db) => {
      const dom = normalizeDomain(extractFirstTag(db, 'domain'));
      const selector = extractFirstTag(db, 'selector') || 'default';
      const result = (extractFirstTag(db, 'result') || 'none').toLowerCase();
      const aligned = result === 'pass' && evaluateAlignment(headerFrom, dom, policyPublished.adkim);
      return { domain: dom, selector, result, aligned };
    });

    const spfBlocks = extractAllTags(authXml, 'spf');
    const spfResults = spfBlocks.map((sb) => {
      const dom = normalizeDomain(extractFirstTag(sb, 'domain') || envelopeFrom);
      const scope = (extractFirstTag(sb, 'scope') || 'mfrom').toLowerCase();
      const result = (extractFirstTag(sb, 'result') || 'none').toLowerCase();
      const aligned = result === 'pass' && evaluateAlignment(headerFrom, dom, policyPublished.aspf);
      return { domain: dom, scope, result, aligned };
    });

    const dkimAlignedPass = dkimResults.some((d) => d.aligned) || evalDkim === 'pass';
    const spfAlignedPass = spfResults.some((s) => s.aligned) || evalSpf === 'pass';
    const dmarcPass = dkimAlignedPass || spfAlignedPass;

    const rawDkimPass = dkimResults.some((d) => d.result === 'pass');
    const rawSpfPass = spfResults.some((s) => s.result === 'pass');
    const espName = identifyEsp({
      sourceIp,
      spfDomain: spfResults[0]?.domain || envelopeFrom,
      dkimDomains: dkimResults.map((d) => d.domain)
    });

    const isKnownEsp = espName !== 'Unknown / Unverified Source';
    const isExplicitlyAuthorized = authorizedSet.has(espName.toLowerCase()) ||
      dkimResults.some((d) => authorizedSet.has(d.domain)) ||
      spfResults.some((s) => authorizedSet.has(s.domain));

    let classification;
    let spoofRiskScore = 0;
    if (dmarcPass) {
      classification = 'ALIGNED_PASS';
      spoofRiskScore = 5;
    } else if (isKnownEsp || rawDkimPass || rawSpfPass || reasonType === 'forwarded' || reasonType === 'mailing_list') {
      classification = 'SHADOW_IT_UNALIGNED';
      spoofRiskScore = isExplicitlyAuthorized ? 25 : 48;
    } else {
      classification = 'SPOOFING_ATTACK';
      spoofRiskScore = disposition === 'reject' ? 78 : 95;
    }

    totalMessages += count;
    if (classification === 'ALIGNED_PASS') alignedPassMessages += count;
    else if (classification === 'SHADOW_IT_UNALIGNED') shadowItMessages += count;
    else spoofingMessages += count;

    records.push({
      sourceIp,
      count,
      disposition,
      headerFrom,
      envelopeFrom,
      espName,
      dkimAlignedPass,
      spfAlignedPass,
      dmarcPass,
      reasonType,
      classification,
      spoofRiskScore,
      dkimResults,
      spfResults
    });
  }

  const alignedPassRatePct = totalMessages > 0
    ? Number(((alignedPassMessages / totalMessages) * 100).toFixed(2))
    : 0;
  const spoofingRatePct = totalMessages > 0
    ? Number(((spoofingMessages / totalMessages) * 100).toFixed(2))
    : 0;

  return {
    orgName,
    reporterEmail,
    reportId,
    beginDate: new Date(beginEpoch * 1000).toISOString(),
    endDate: new Date(endEpoch * 1000).toISOString(),
    policyPublished,
    records,
    summary: {
      totalMessages,
      alignedPassMessages,
      shadowItMessages,
      spoofingMessages,
      alignedPassRatePct,
      spoofingRatePct
    }
  };
}

/**
 * Ingests an RFC 7489 DMARC RUA report (raw XML, Base64, gzip, zlib, or zip) with deduplication.
 */
function ingestRuaReport(store, input, actorEmail = 'system') {
  const clean = sanitizeObject(input || {});
  const { xmlText, detectedEncoding } = decodeRuaPayload({
    xml: clean.xml,
    payloadBase64: clean.payloadBase64,
    encoding: clean.encoding || 'auto'
  });

  // Pre-parse to determine domain and authorized senders
  const preliminary = parseRuaXml(xmlText, []);
  const targetDomainName = normalizeDomain(clean.domainOverride || preliminary.policyPublished.domain);

  let domainObj = store.state.domains.find((d) => d.domain === targetDomainName);
  if (!domainObj && clean.autoCreateDomain !== false) {
    domainObj = {
      id: randomId('dom'),
      domain: targetDomainName,
      clientName: String(clean.clientName || targetDomainName),
      ownerEmail: String(clean.ownerEmail || actorEmail),
      spfRecord: 'v=spf1 ~all',
      dmarcRecord: `v=DMARC1; p=${preliminary.policyPublished.p}; pct=${preliminary.policyPublished.pct}; adkim=${preliminary.policyPublished.adkim}; aspf=${preliminary.policyPublished.aspf};`,
      bimiRecord: null,
      mtaStsPolicy: null,
      tlsRptRecord: null,
      authorizedSenders: ['Google Workspace'],
      status: 'MONITORING',
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };
    store.state.domains.push(domainObj);
  }

  const parsed = parseRuaXml(xmlText, domainObj ? domainObj.authorizedSenders : []);
  const dedupKey = sha256Hex(`${parsed.orgName.toLowerCase()}|${parsed.reportId}|${targetDomainName}`);

  const duplicate = store.state.ruaReports.find((r) => r.dedupKey === dedupKey);
  if (duplicate) {
    const err = new Error(`Duplicate RUA report "${parsed.reportId}" from ${parsed.orgName} for ${targetDomainName}`);
    err.status = 409;
    err.code = 'RUA_DUPLICATE_REPORT';
    err.details = { existingReportId: duplicate.id, reportId: parsed.reportId };
    throw err;
  }

  const report = {
    id: randomId('rua'),
    domainId: domainObj ? domainObj.id : null,
    domain: targetDomainName,
    dedupKey,
    xmlSha256: sha256Hex(xmlText),
    detectedEncoding,
    orgName: parsed.orgName,
    reporterEmail: parsed.reporterEmail,
    reportId: parsed.reportId,
    beginDate: parsed.beginDate,
    endDate: parsed.endDate,
    policyPublished: parsed.policyPublished,
    records: parsed.records,
    summary: parsed.summary,
    ingestedBy: actorEmail,
    ingestedAt: new Date().toISOString()
  };

  store.state.ruaReports.push(report);
  store.appendAudit({
    action: 'rua.report.ingested',
    actor: actorEmail,
    resourceType: 'rua_report',
    resourceId: report.id,
    details: {
      domain: targetDomainName,
      orgName: report.orgName,
      reportId: report.reportId,
      detectedEncoding,
      totalMessages: report.summary.totalMessages,
      alignedPassRatePct: report.summary.alignedPassRatePct,
      spoofingMessages: report.summary.spoofingMessages
    }
  });
  store.save();
  return report;
}

/**
 * Aggregates RUA sender intelligence for a given domain.
 */
function aggregateDomainTelemetry(store, domainName) {
  const dom = normalizeDomain(domainName);
  const reports = store.state.ruaReports.filter((r) => r.domain === dom);
  let totalMessages = 0;
  let alignedPassMessages = 0;
  let shadowItMessages = 0;
  let spoofingMessages = 0;

  const senderMap = new Map();
  for (const rep of reports) {
    for (const rec of rep.records) {
      totalMessages += rec.count;
      if (rec.classification === 'ALIGNED_PASS') alignedPassMessages += rec.count;
      else if (rec.classification === 'SHADOW_IT_UNALIGNED') shadowItMessages += rec.count;
      else spoofingMessages += rec.count;

      const key = `${rec.espName}|${rec.sourceIp}|${rec.classification}`;
      const existing = senderMap.get(key) || {
        espName: rec.espName,
        sourceIp: rec.sourceIp,
        classification: rec.classification,
        count: 0,
        dkimAlignedPass: 0,
        spfAlignedPass: 0,
        maxSpoofRiskScore: 0,
        lastDisposition: rec.disposition,
        dkimSelectors: new Set()
      };
      existing.count += rec.count;
      if (rec.dkimAlignedPass) existing.dkimAlignedPass += rec.count;
      if (rec.spfAlignedPass) existing.spfAlignedPass += rec.count;
      existing.maxSpoofRiskScore = Math.max(existing.maxSpoofRiskScore, rec.spoofRiskScore);
      existing.lastDisposition = rec.disposition;
      for (const dk of rec.dkimResults || []) {
        if (dk.selector) existing.dkimSelectors.add(`${dk.selector}@${dk.domain}`);
      }
      senderMap.set(key, existing);
    }
  }

  const senders = Array.from(senderMap.values())
    .map((s) => ({
      ...s,
      dkimSelectors: Array.from(s.dkimSelectors)
    }))
    .sort((a, b) => b.count - a.count);

  const alignedPassRatePct = totalMessages > 0
    ? Number(((alignedPassMessages / totalMessages) * 100).toFixed(2))
    : 100;
  const spoofingRatePct = totalMessages > 0
    ? Number(((spoofingMessages / totalMessages) * 100).toFixed(2))
    : 0;

  const shadowItSenders = senders.filter((s) => s.classification === 'SHADOW_IT_UNALIGNED');
  const spoofingSenders = senders.filter((s) => s.classification === 'SPOOFING_ATTACK');

  return {
    domain: dom,
    reportCount: reports.length,
    totalMessages,
    alignedPassMessages,
    shadowItMessages,
    spoofingMessages,
    alignedPassRatePct,
    spoofingRatePct,
    shadowItSenderCount: shadowItSenders.length,
    spoofingSenderCount: spoofingSenders.length,
    senders
  };
}

/**
 * Ingests an RFC 6591 RUF Forensic failure sample (PII-safe metadata + SHA-256 subject hash).
 */
function ingestRufSample(store, input, actorEmail = 'system') {
  const clean = sanitizeObject(input || {});
  const domain = normalizeDomain(clean.domain || clean.headerFrom);
  if (!domain) {
    const err = new Error('RUF forensic sample requires domain or headerFrom');
    err.status = 400;
    err.code = 'RUF_DOMAIN_REQUIRED';
    throw err;
  }
  const sample = {
    id: randomId('ruf'),
    domain,
    sourceIp: String(clean.sourceIp || '0.0.0.0'),
    headerFrom: String(clean.headerFrom || `spoofed@${domain}`),
    envelopeFrom: String(clean.envelopeFrom || ''),
    subjectHash: clean.subject ? sha256Hex(clean.subject) : sha256Hex(clean.subjectHash || randomId('subj')),
    authFailureReason: String(clean.authFailureReason || 'dkim=fail; spf=fail'),
    disposition: String(clean.disposition || 'none').toLowerCase(),
    reporterOrg: String(clean.reporterOrg || 'Forensic Feedback Loop'),
    severity: String(clean.severity || 'HIGH').toUpperCase(),
    receivedAt: clean.receivedAt || new Date().toISOString(),
    ingestedBy: actorEmail
  };

  store.state.rufSamples.push(sample);
  store.appendAudit({
    action: 'ruf.sample.ingested',
    actor: actorEmail,
    resourceType: 'ruf_sample',
    resourceId: sample.id,
    details: { domain, sourceIp: sample.sourceIp, severity: sample.severity, disposition: sample.disposition }
  });
  store.save();
  return sample;
}

module.exports = {
  KNOWN_ESP_SIGNATURES,
  decodeRuaPayload,
  parseRuaXml,
  ingestRuaReport,
  aggregateDomainTelemetry,
  ingestRufSample,
  evaluateAlignment,
  identifyEsp
};
