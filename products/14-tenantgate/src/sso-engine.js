import crypto from 'node:crypto';
import zlib from 'node:zlib';
import {
  base64UrlEncode,
  escapeXml,
  randomId,
  safeEqual,
  sha256Hex,
  signJwt,
  verifyJwt
} from './security.js';

// --- Minimal Canonical XML Helpers for SAML 2.0 ---

function normalizeXmlWhitespace(xml) {
  return String(xml).replace(/\r\n/g, '\n').replace(/\r/g, '\n').trim();
}

function stripSignatureBlock(xml) {
  return String(xml).replace(/<(?:[a-zA-Z0-9_-]+:)?Signature\b[\s\S]*?<\/(?:[a-zA-Z0-9_-]+:)?Signature>/g, '');
}

function extractTagContent(xml, localName) {
  const re = new RegExp(`<(?:[a-zA-Z0-9_-]+:)?${localName}\\b[^>]*>([\\s\\S]*?)<\\/(?:[a-zA-Z0-9_-]+:)?${localName}>`, 'i');
  const match = re.exec(xml);
  return match ? decodeXmlEntities(match[1].trim()) : null;
}

function extractAllMatches(xml, regex) {
  const results = [];
  let m;
  while ((m = regex.exec(xml)) !== null) {
    results.push(m);
  }
  return results;
}

function decodeXmlEntities(str) {
  return String(str)
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');
}

function parseAttributesFromTag(tagHeader) {
  const attrs = {};
  const attrRe = /([a-zA-Z0-9_:-]+)\s*=\s*"([^"]*)"/g;
  let m;
  while ((m = attrRe.exec(tagHeader)) !== null) {
    attrs[m[1]] = decodeXmlEntities(m[2]);
  }
  return attrs;
}

export function generateSpMetadataXml({ baseUrl, connection, signingKey }) {
  const entityId = connection.spEntityId || `${baseUrl}/api/sso/saml/${connection.id}/metadata.xml`;
  const acsUrl = `${baseUrl}/api/sso/saml/${connection.id}/acs`;
  const certBody = signingKey?.publicKeyPem
    ? signingKey.publicKeyPem
        .replace(/-----BEGIN [A-Z ]+-----/g, '')
        .replace(/-----END [A-Z ]+-----/g, '')
        .replace(/\s+/g, '')
    : '';
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${escapeXml(entityId)}">`,
    '  <md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">',
    certBody
      ? [
          '    <md:KeyDescriptor use="signing">',
          '      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">',
          `        <ds:KeyName>${escapeXml(signingKey.kid || 'tenantgate-sp')}</ds:KeyName>`,
          `        <ds:X509Data><ds:X509Certificate>${certBody}</ds:X509Certificate></ds:X509Data>`,
          '      </ds:KeyInfo>',
          '    </md:KeyDescriptor>'
        ].join('\n')
      : '',
    '    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>',
    `    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="${escapeXml(acsUrl)}" index="0" isDefault="true"/>`,
    '  </md:SPSSODescriptor>',
    '</md:EntityDescriptor>'
  ]
    .filter(Boolean)
    .join('\n');
}

export function buildSamlAuthnRequest({ requestId, issueInstant, acsUrl, spEntityId, destination }) {
  const xml = [
    `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"`,
    ` ID="${escapeXml(requestId)}" Version="2.0" IssueInstant="${escapeXml(issueInstant)}"`,
    ` Destination="${escapeXml(destination)}" AssertionConsumerServiceURL="${escapeXml(acsUrl)}"`,
    ` ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">`,
    `<saml:Issuer>${escapeXml(spEntityId)}</saml:Issuer>`,
    `<samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" AllowCreate="true"/>`,
    '</samlp:AuthnRequest>'
  ].join('');
  const deflated = zlib.deflateRawSync(Buffer.from(xml, 'utf8'));
  return {
    xml,
    samlRequestParam: deflated.toString('base64')
  };
}

/**
 * Cryptographically signs a SAML 2.0 Response using RSA-SHA256 (for testing & built-in IdP Simulator).
 */
export function signSamlResponse({
  idpEntityId,
  idpPrivateKeyPem,
  acsUrl,
  audience,
  inResponseTo,
  email,
  firstName = '',
  lastName = '',
  groups = [],
  department = '',
  assertionId = `_${randomId('assert')}`,
  responseId = `_${randomId('resp')}`,
  nowMs = Date.now(),
  ttlSec = 300
}) {
  const issueInstant = new Date(nowMs).toISOString();
  const notBefore = new Date(nowMs - 30_000).toISOString();
  const notOnOrAfter = new Date(nowMs + ttlSec * 1000).toISOString();

  const groupValues = groups
    .map((g) => `<saml:AttributeValue>${escapeXml(g)}</saml:AttributeValue>`)
    .join('');

  const unsignedAssertion = [
    `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${escapeXml(assertionId)}" Version="2.0" IssueInstant="${issueInstant}">`,
    `<saml:Issuer>${escapeXml(idpEntityId)}</saml:Issuer>`,
    '<saml:Subject>',
    `<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${escapeXml(email)}</saml:NameID>`,
    `<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">`,
    `<saml:SubjectConfirmationData NotOnOrAfter="${notOnOrAfter}" Recipient="${escapeXml(acsUrl)}"${inResponseTo ? ` InResponseTo="${escapeXml(inResponseTo)}"` : ''}/>`,
    '</saml:SubjectConfirmation>',
    '</saml:Subject>',
    `<saml:Conditions NotBefore="${notBefore}" NotOnOrAfter="${notOnOrAfter}">`,
    `<saml:AudienceRestriction><saml:Audience>${escapeXml(audience)}</saml:Audience></saml:AudienceRestriction>`,
    '</saml:Conditions>',
    `<saml:AuthnStatement AuthnInstant="${issueInstant}" SessionIndex="${escapeXml(assertionId)}">`,
    '<saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>',
    '</saml:AuthnStatement>',
    '<saml:AttributeStatement>',
    `<saml:Attribute Name="email"><saml:AttributeValue>${escapeXml(email)}</saml:AttributeValue></saml:Attribute>`,
    `<saml:Attribute Name="firstName"><saml:AttributeValue>${escapeXml(firstName)}</saml:AttributeValue></saml:Attribute>`,
    `<saml:Attribute Name="lastName"><saml:AttributeValue>${escapeXml(lastName)}</saml:AttributeValue></saml:Attribute>`,
    `<saml:Attribute Name="department"><saml:AttributeValue>${escapeXml(department)}</saml:AttributeValue></saml:Attribute>`,
    `<saml:Attribute Name="groups">${groupValues}</saml:Attribute>`,
    '</saml:AttributeStatement>',
    '</saml:Assertion>'
  ].join('');

  const canonicalAssertion = normalizeXmlWhitespace(unsignedAssertion);
  const digestValue = crypto.createHash('sha256').update(canonicalAssertion, 'utf8').digest('base64');

  const signedInfo = [
    '<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">',
    '<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>',
    '<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>',
    `<ds:Reference URI="#${escapeXml(assertionId)}">`,
    '<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>',
    `<ds:DigestValue>${digestValue}</ds:DigestValue>`,
    '</ds:Reference>',
    '</ds:SignedInfo>'
  ].join('');

  const keyObj = crypto.createPrivateKey(idpPrivateKeyPem);
  const signatureValue = crypto.sign('sha256', Buffer.from(normalizeXmlWhitespace(signedInfo), 'utf8'), keyObj).toString('base64');

  const signatureBlock = [
    '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">',
    signedInfo,
    `<ds:SignatureValue>${signatureValue}</ds:SignatureValue>`,
    '</ds:Signature>'
  ].join('');

  const signedAssertion = unsignedAssertion.replace(
    `</saml:Issuer>`,
    `</saml:Issuer>${signatureBlock}`
  );

  const responseXml = [
    `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"`,
    ` ID="${escapeXml(responseId)}" Version="2.0" IssueInstant="${issueInstant}" Destination="${escapeXml(acsUrl)}"${inResponseTo ? ` InResponseTo="${escapeXml(inResponseTo)}"` : ''}>`,
    `<saml:Issuer>${escapeXml(idpEntityId)}</saml:Issuer>`,
    '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>',
    signedAssertion,
    '</samlp:Response>'
  ].join('');

  return {
    assertionId,
    responseId,
    xml: responseXml,
    samlResponseBase64: Buffer.from(responseXml, 'utf8').toString('base64')
  };
}

/**
 * Verifies a SAML 2.0 Response with strict XXE, XSW (XML Signature Wrapping),
 * RSA-SHA256 signature, digest, audience, recipient, window, and replay protection.
 */
export function verifySamlResponse({
  samlResponseBase64,
  samlResponseXml,
  idpPublicKeyPem,
  expectedIdpEntityId,
  expectedAcsUrl,
  expectedAudience,
  expectedInResponseTo = null,
  seenAssertionIds = new Set(),
  nowMs = Date.now(),
  clockSkewMs = 60_000
}) {
  let xml = samlResponseXml;
  if (!xml && samlResponseBase64) {
    try {
      xml = Buffer.from(String(samlResponseBase64), 'base64').toString('utf8');
    } catch {
      return { valid: false, code: 'SAML_INVALID_BASE64', message: 'Invalid base64 SAMLResponse' };
    }
  }
  if (!xml || typeof xml !== 'string') {
    return { valid: false, code: 'SAML_MISSING_PAYLOAD', message: 'Missing SAMLResponse payload' };
  }

  // 1. Block XXE / DTD entity expansion
  if (/<!DOCTYPE|<!ENTITY/i.test(xml)) {
    return { valid: false, code: 'SAML_XXE_BLOCKED', message: 'DOCTYPE/ENTITY declarations are forbidden in SAML XML' };
  }

  // 2. XML Signature Wrapping (XSW) Protection: strictly require exactly ONE Assertion element
  const assertionMatches = extractAllMatches(
    xml,
    /<(?:[a-zA-Z0-9_-]+:)?Assertion\b([^>]*)>([\s\S]*?)<\/(?:[a-zA-Z0-9_-]+:)?Assertion>/g
  );
  if (assertionMatches.length === 0) {
    return { valid: false, code: 'SAML_NO_ASSERTION', message: 'No SAML Assertion found in Response' };
  }
  if (assertionMatches.length > 1) {
    return {
      valid: false,
      code: 'SAML_XSW_MULTIPLE_ASSERTIONS',
      message: `XML Signature Wrapping guard rejected ${assertionMatches.length} Assertion elements`
    };
  }

  const assertionFull = assertionMatches[0][0];
  const assertionAttrs = parseAttributesFromTag(assertionMatches[0][1]);
  const assertionId = assertionAttrs.ID;
  if (!assertionId) {
    return { valid: false, code: 'SAML_MISSING_ASSERTION_ID', message: 'Assertion is missing required ID attribute' };
  }

  // 3. Replay detection
  if (seenAssertionIds.has(assertionId)) {
    return { valid: false, code: 'SAML_REPLAY_DETECTED', message: `SAML Assertion ID ${assertionId} was already consumed` };
  }

  // 4. Verify Status Success
  const statusMatch = /<(?:[a-zA-Z0-9_-]+:)?StatusCode\b[^>]*Value="([^"]+)"/i.exec(xml);
  if (!statusMatch || !statusMatch[1].endsWith(':Success')) {
    return { valid: false, code: 'SAML_STATUS_FAILED', message: `SAML StatusCode is not Success (${statusMatch?.[1] || 'missing'})` };
  }

  // 5. Extract and verify Signature inside the Assertion (and ensure Reference URI matches Assertion ID)
  const signatureMatch = /<(?:[a-zA-Z0-9_-]+:)?Signature\b[\s\S]*?<\/(?:[a-zA-Z0-9_-]+:)?Signature>/.exec(assertionFull);
  if (!signatureMatch) {
    return { valid: false, code: 'SAML_UNSIGNED_ASSERTION', message: 'Assertion does not contain an XML Signature' };
  }
  const signatureXml = signatureMatch[0];
  const signedInfoMatch = /<(?:[a-zA-Z0-9_-]+:)?SignedInfo\b[\s\S]*?<\/(?:[a-zA-Z0-9_-]+:)?SignedInfo>/.exec(signatureXml);
  const sigValue = extractTagContent(signatureXml, 'SignatureValue');
  const digestValue = extractTagContent(signatureXml, 'DigestValue');
  const refMatch = /<(?:[a-zA-Z0-9_-]+:)?Reference\b[^>]*URI="#([^"]+)"/.exec(signatureXml);

  if (!signedInfoMatch || !sigValue || !digestValue || !refMatch) {
    return { valid: false, code: 'SAML_MALFORMED_SIGNATURE', message: 'Incomplete XML Signature elements' };
  }
  if (!safeEqual(refMatch[1], assertionId)) {
    return {
      valid: false,
      code: 'SAML_XSW_REFERENCE_MISMATCH',
      message: `Signature Reference URI (#${refMatch[1]}) does not match Assertion ID (#${assertionId})`
    };
  }

  // Verify Digest over the Assertion with Signature stripped
  const strippedAssertion = normalizeXmlWhitespace(stripSignatureBlock(assertionFull));
  const computedDigest = crypto.createHash('sha256').update(strippedAssertion, 'utf8').digest('base64');
  if (!safeEqual(computedDigest, digestValue.replace(/\s+/g, ''))) {
    return { valid: false, code: 'SAML_DIGEST_MISMATCH', message: 'Assertion SHA-256 digest mismatch (tampered assertion)' };
  }

  // Verify RSA-SHA256 Signature over SignedInfo
  if (!idpPublicKeyPem) {
    return { valid: false, code: 'SAML_NO_IDP_KEY', message: 'Connection has no configured IdP public key / certificate' };
  }
  let sigVerified = false;
  try {
    const pubKey = crypto.createPublicKey(idpPublicKeyPem);
    const sigBuf = Buffer.from(sigValue.replace(/\s+/g, ''), 'base64');
    sigVerified = crypto.verify('sha256', Buffer.from(normalizeXmlWhitespace(signedInfoMatch[0]), 'utf8'), pubKey, sigBuf);
  } catch (err) {
    return { valid: false, code: 'SAML_KEY_ERROR', message: `Invalid IdP public key: ${err.message}` };
  }
  if (!sigVerified) {
    return { valid: false, code: 'SAML_INVALID_SIGNATURE', message: 'RSA-SHA256 XML signature verification failed' };
  }

  // 6. Validate Issuer, Audience, Recipient, InResponseTo, NotBefore/NotOnOrAfter
  const assertionIssuer = extractTagContent(strippedAssertion, 'Issuer');
  if (expectedIdpEntityId && assertionIssuer !== expectedIdpEntityId) {
    return { valid: false, code: 'SAML_ISSUER_MISMATCH', message: `Expected issuer ${expectedIdpEntityId}, got ${assertionIssuer}` };
  }

  const audience = extractTagContent(strippedAssertion, 'Audience');
  if (expectedAudience && audience !== expectedAudience) {
    return { valid: false, code: 'SAML_AUDIENCE_MISMATCH', message: `Expected audience ${expectedAudience}, got ${audience}` };
  }

  const scdMatch = /<(?:[a-zA-Z0-9_-]+:)?SubjectConfirmationData\b([^>]*)\/?>/.exec(strippedAssertion);
  const scdAttrs = scdMatch ? parseAttributesFromTag(scdMatch[1]) : {};
  if (expectedAcsUrl && scdAttrs.Recipient && scdAttrs.Recipient !== expectedAcsUrl) {
    return { valid: false, code: 'SAML_RECIPIENT_MISMATCH', message: `Expected Recipient ${expectedAcsUrl}, got ${scdAttrs.Recipient}` };
  }
  if (expectedInResponseTo && scdAttrs.InResponseTo && scdAttrs.InResponseTo !== expectedInResponseTo) {
    return { valid: false, code: 'SAML_IN_RESPONSE_TO_MISMATCH', message: 'InResponseTo does not match AuthnRequest ID' };
  }

  const condMatch = /<(?:[a-zA-Z0-9_-]+:)?Conditions\b([^>]*)>/.exec(strippedAssertion);
  const condAttrs = condMatch ? parseAttributesFromTag(condMatch[1]) : {};
  if (condAttrs.NotBefore) {
    const nb = Date.parse(condAttrs.NotBefore);
    if (!Number.isNaN(nb) && nowMs + clockSkewMs < nb) {
      return { valid: false, code: 'SAML_NOT_YET_VALID', message: 'SAML Assertion NotBefore is in the future' };
    }
  }
  if (condAttrs.NotOnOrAfter) {
    const noa = Date.parse(condAttrs.NotOnOrAfter);
    if (!Number.isNaN(noa) && nowMs - clockSkewMs >= noa) {
      return { valid: false, code: 'SAML_EXPIRED', message: 'SAML Assertion has expired (NotOnOrAfter)' };
    }
  }

  // 7. Extract Identity Profile & Attributes
  const nameId = extractTagContent(strippedAssertion, 'NameID');
  const attributes = {};
  const attrMatches = extractAllMatches(
    strippedAssertion,
    /<(?:[a-zA-Z0-9_-]+:)?Attribute\b([^>]*)>([\s\S]*?)<\/(?:[a-zA-Z0-9_-]+:)?Attribute>/g
  );
  for (const m of attrMatches) {
    const aAttrs = parseAttributesFromTag(m[1]);
    const name = aAttrs.Name || aAttrs.FriendlyName;
    if (!name) continue;
    const vals = extractAllMatches(
      m[2],
      /<(?:[a-zA-Z0-9_-]+:)?AttributeValue\b[^>]*>([\s\S]*?)<\/(?:[a-zA-Z0-9_-]+:)?AttributeValue>/g
    ).map((vm) => decodeXmlEntities(vm[1].trim()));
    attributes[name] = vals.length <= 1 ? (vals[0] ?? '') : vals;
  }

  const email = String(attributes.email || nameId || '').trim().toLowerCase();
  if (!email || !email.includes('@')) {
    return { valid: false, code: 'SAML_MISSING_EMAIL', message: 'Could not extract valid email from SAML Assertion' };
  }

  const groupsRaw = attributes.groups;
  const groups = Array.isArray(groupsRaw)
    ? groupsRaw.filter(Boolean)
    : groupsRaw
      ? [String(groupsRaw)]
      : [];

  return {
    valid: true,
    assertionId,
    issuer: assertionIssuer,
    profile: {
      email,
      firstName: String(attributes.firstName || '').trim(),
      lastName: String(attributes.lastName || '').trim(),
      department: String(attributes.department || '').trim(),
      groups,
      rawAttributes: attributes
    }
  };
}

// --- OIDC / PKCE Engine ---

export function createPkcePair() {
  const codeVerifier = base64UrlEncode(crypto.randomBytes(32));
  const codeChallenge = base64UrlEncode(crypto.createHash('sha256').update(codeVerifier).digest());
  return { codeVerifier, codeChallenge, method: 'S256' };
}

export function verifyOidcIdToken({
  idToken,
  connection,
  expectedNonce = null,
  seenJtis = new Set(),
  nowMs = Date.now()
}) {
  const keyResolver = (header) => {
    if (header.alg === 'HS256') {
      return connection.clientSecretPlain || null;
    }
    if (connection.jwks && Array.isArray(connection.jwks.keys)) {
      const match = connection.jwks.keys.find((k) => !header.kid || k.kid === header.kid);
      if (match) return match;
    }
    if (connection.idpPublicKeyPem) {
      return { publicKeyPem: connection.idpPublicKeyPem };
    }
    return null;
  };

  const res = verifyJwt(idToken, keyResolver, {
    allowedAlgs: ['RS256', 'EdDSA', 'HS256'],
    issuer: connection.issuer || undefined,
    audience: connection.clientId || undefined,
    nonce: expectedNonce || undefined,
    nowMs
  });

  if (!res.valid) {
    return { valid: false, code: res.error, message: res.message };
  }

  const p = res.payload;
  if (p.jti && seenJtis.has(p.jti)) {
    return { valid: false, code: 'OIDC_REPLAY_DETECTED', message: `ID Token jti ${p.jti} already consumed` };
  }
  const email = String(p.email || p.preferred_username || '').trim().toLowerCase();
  if (!email || !email.includes('@')) {
    return { valid: false, code: 'OIDC_MISSING_EMAIL', message: 'ID token does not include a valid email claim' };
  }
  const groups = Array.isArray(p.groups) ? p.groups.map(String) : [];

  return {
    valid: true,
    jti: p.jti || sha256Hex(idToken).slice(0, 24),
    profile: {
      email,
      firstName: String(p.given_name || (p.name ? String(p.name).split(' ')[0] : '')).trim(),
      lastName: String(p.family_name || (p.name ? String(p.name).split(' ').slice(1).join(' ') : '')).trim(),
      department: String(p.department || '').trim(),
      groups,
      rawClaims: p
    }
  };
}

// --- Domain Discovery & JIT Role Resolution ---

export function extractEmailDomain(email) {
  const clean = String(email || '').trim().toLowerCase();
  const at = clean.lastIndexOf('@');
  if (at <= 0 || at === clean.length - 1) return null;
  return clean.slice(at + 1);
}

export function discoverConnectionByEmail(state, email) {
  const domain = extractEmailDomain(email);
  if (!domain) return { found: false, domain: null, reason: 'Invalid email address' };

  for (const tenant of state.tenants) {
    const domRec = (tenant.domains || []).find((d) => d.domain.toLowerCase() === domain);
    if (!domRec) continue;
    const conn = state.ssoConnections.find(
      (c) => c.tenantId === tenant.id && c.enabled && (!domRec.connectionId || c.id === domRec.connectionId)
    );
    return {
      found: Boolean(conn),
      domain,
      domainVerified: Boolean(domRec.verified),
      enforceSso: Boolean(tenant.enforceSso && domRec.verified && conn),
      tenantId: tenant.id,
      tenantName: tenant.name,
      tenantSlug: tenant.slug,
      connection: conn
        ? {
            id: conn.id,
            name: conn.name,
            protocol: conn.protocol,
            provider: conn.provider
          }
        : null
    };
  }
  return { found: false, domain, enforceSso: false, connection: null };
}

export function resolveRolesFromGroups(tenant, groupNames = [], fallbackRole = 'member') {
  const mappings = tenant.groupRoleMappings || [];
  const roles = new Set();
  const normalizedGroups = new Set(groupNames.map((g) => String(g).trim().toLowerCase()));
  for (const m of mappings) {
    if (normalizedGroups.has(String(m.groupName || '').trim().toLowerCase())) {
      roles.add(m.role);
    }
  }
  if (roles.size === 0 && fallbackRole) {
    roles.add(fallbackRole);
  }
  return Array.from(roles);
}

export function issueSessionJwt({ user, tenant, connectionId, authMethod, signingKey, issuer, ttlSec = 3600, nowMs = Date.now() }) {
  const sessionId = randomId('sess');
  const expMs = nowMs + ttlSec * 1000;
  const jwt = signJwt(
    {
      sub: user.id,
      jti: sessionId,
      tid: tenant.id,
      tenantSlug: tenant.slug,
      email: user.email,
      name: `${user.firstName || ''} ${user.lastName || ''}`.trim() || user.email,
      roles: user.roles || ['member'],
      groups: user.groups || [],
      amr: [authMethod || 'sso'],
      ssoConnectionId: connectionId || null
    },
    signingKey,
    {
      issuer,
      audience: tenant.slug,
      expiresInSec: ttlSec,
      nowMs
    }
  );
  return {
    session: {
      id: sessionId,
      tenantId: tenant.id,
      userId: user.id,
      email: user.email,
      roles: [...(user.roles || ['member'])],
      authMethod: authMethod || 'sso',
      connectionId: connectionId || null,
      createdAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(expMs).toISOString(),
      revokedAt: null,
      revokedReason: null
    },
    token: jwt
  };
}
