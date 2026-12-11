'use strict';

const crypto = require('node:crypto');
const tls = require('node:tls');
const net = require('node:net');
const { assertSafeHost } = require('./security');

const SIG_OIDS = {
  '1.2.840.113549.1.1.4': { name: 'md5WithRSAEncryption', hash: 'md5', weak: true },
  '1.2.840.113549.1.1.5': { name: 'sha1WithRSAEncryption', hash: 'sha1', weak: true },
  '1.2.840.113549.1.1.11': { name: 'sha256WithRSAEncryption', hash: 'sha256', weak: false },
  '1.2.840.113549.1.1.12': { name: 'sha384WithRSAEncryption', hash: 'sha384', weak: false },
  '1.2.840.113549.1.1.13': { name: 'sha512WithRSAEncryption', hash: 'sha512', weak: false },
  '1.2.840.113549.1.1.10': { name: 'rsassa-pss', hash: 'sha256', weak: false },
  '1.2.840.10045.4.1': { name: 'ecdsa-with-SHA1', hash: 'sha1', weak: true },
  '1.2.840.10045.4.3.2': { name: 'ecdsa-with-SHA256', hash: 'sha256', weak: false },
  '1.2.840.10045.4.3.3': { name: 'ecdsa-with-SHA384', hash: 'sha384', weak: false },
  '1.2.840.10045.4.3.4': { name: 'ecdsa-with-SHA512', hash: 'sha512', weak: false },
  '1.3.101.112': { name: 'Ed25519', hash: 'sha512', weak: false },
  '1.3.101.113': { name: 'Ed448', hash: 'shake256', weak: false }
};

const EC_CURVE_BITS = {
  'prime256v1': 256,
  'P-256': 256,
  'secp256r1': 256,
  'secp384r1': 384,
  'P-384': 384,
  'secp521r1': 521,
  'P-521': 521,
  'secp256k1': 256
};

// ---------------- Pure-JS ASN.1 DER Encoder ----------------

function derLength(len) {
  if (len < 128) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag, content) {
  const buf = Buffer.isBuffer(content) ? content : Buffer.concat(content);
  return Buffer.concat([Buffer.from([tag]), derLength(buf.length), buf]);
}

function derSequence(items) {
  return derTag(0x30, items);
}

function derSet(items) {
  return derTag(0x31, items);
}

function derInteger(bufOrNum) {
  let buf;
  if (typeof bufOrNum === 'number') {
    const hex = bufOrNum.toString(16);
    buf = Buffer.from(hex.length % 2 ? `0${hex}` : hex, 'hex');
  } else {
    buf = Buffer.from(bufOrNum);
  }
  let start = 0;
  while (start < buf.length - 1 && buf[start] === 0x00) start += 1;
  buf = buf.subarray(start);
  if (buf[0] & 0x80) {
    buf = Buffer.concat([Buffer.from([0x00]), buf]);
  }
  return derTag(0x02, buf);
}

function derBitString(buf, unusedBits = 0) {
  return derTag(0x03, Buffer.concat([Buffer.from([unusedBits]), buf]));
}

function derOctetString(buf) {
  return derTag(0x04, buf);
}

function derNull() {
  return Buffer.from([0x05, 0x00]);
}

function derBoolean(val) {
  return Buffer.from([0x01, 0x01, val ? 0xff : 0x00]);
}

function derOid(oidStr) {
  const parts = oidStr.split('.').map((n) => Number(n));
  const out = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i += 1) {
    let val = parts[i];
    if (val === 0) {
      out.push(0);
    } else {
      const stack = [];
      while (val > 0) {
        stack.unshift(val & 0x7f);
        val = Math.floor(val / 128);
      }
      for (let j = 0; j < stack.length - 1; j += 1) {
        out.push(stack[j] | 0x80);
      }
      out.push(stack[stack.length - 1]);
    }
  }
  return derTag(0x06, Buffer.from(out));
}

function derUtf8String(str) {
  return derTag(0x0c, Buffer.from(String(str), 'utf8'));
}

function derTime(date) {
  const d = date instanceof Date ? date : new Date(date);
  const pad = (n) => String(n).padStart(2, '0');
  const year = d.getUTCFullYear();
  const rest = `${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`;
  if (year >= 1950 && year <= 2049) {
    return derTag(0x17, Buffer.from(`${String(year).slice(-2)}${rest}`, 'ascii'));
  }
  return derTag(0x18, Buffer.from(`${year}${rest}`, 'ascii'));
}

function derExplicit(tagNum, content) {
  return derTag(0xa0 | tagNum, content);
}

function derName(attrs) {
  const rdns = [];
  const mapping = [
    ['C', '2.5.4.6'],
    ['O', '2.5.4.10'],
    ['OU', '2.5.4.11'],
    ['CN', '2.5.4.3']
  ];
  for (const [key, oid] of mapping) {
    if (attrs[key]) {
      const valBuf = key === 'C'
        ? derTag(0x13, Buffer.from(String(attrs[key]), 'ascii'))
        : derUtf8String(attrs[key]);
      rdns.push(derSet([derSequence([derOid(oid), valBuf])]));
    }
  }
  return derSequence(rdns);
}

function algIdentifierFor(sigAlg) {
  if (sigAlg === 'ecdsa-sha256') {
    return derSequence([derOid('1.2.840.10045.4.3.2')]);
  }
  if (sigAlg === 'ed25519') {
    return derSequence([derOid('1.3.101.112')]);
  }
  if (sigAlg === 'rsa-sha1') {
    return derSequence([derOid('1.2.840.113549.1.1.5'), derNull()]);
  }
  return derSequence([derOid('1.2.840.113549.1.1.11'), derNull()]);
}

function buildExtensions({ isCa = false, sans = [], keyUsageBits = null }) {
  const exts = [];

  // BasicConstraints (2.5.29.19)
  const bcVal = isCa ? derSequence([derBoolean(true)]) : derSequence([]);
  exts.push(derSequence([derOid('2.5.29.19'), derBoolean(true), derOctetString(bcVal)]));

  // KeyUsage (2.5.29.15)
  const kuByte = keyUsageBits !== null
    ? keyUsageBits
    : (isCa ? 0x06 : 0xa0); // CA: keyCertSign(5)+cRLSign(6)=0x06; Leaf: digitalSignature(0)+keyEncipherment(2)=0xa0
  const kuVal = derBitString(Buffer.from([kuByte]), 0);
  exts.push(derSequence([derOid('2.5.29.15'), derBoolean(true), derOctetString(kuVal)]));

  // SubjectAltName (2.5.29.17)
  if (Array.isArray(sans) && sans.length > 0) {
    const names = [];
    for (const san of sans) {
      const cleaned = String(san).trim();
      if (!cleaned) continue;
      if (net.isIP(cleaned) === 4) {
        const octets = cleaned.split('.').map((p) => Number(p));
        names.push(derTag(0x87, Buffer.from(octets)));
      } else {
        names.push(derTag(0x82, Buffer.from(cleaned, 'ascii')));
      }
    }
    if (names.length > 0) {
      exts.push(derSequence([derOid('2.5.29.17'), derOctetString(derSequence(names))]));
    }
  }

  return derExplicit(3, derSequence(exts));
}

function derToPem(derBuf, label = 'CERTIFICATE') {
  const b64 = derBuf.toString('base64');
  const lines = [];
  for (let i = 0; i < b64.length; i += 64) {
    lines.push(b64.slice(i, i + 64));
  }
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

function generateKeypairForType(keyType = 'ec-p256') {
  if (keyType === 'ed25519') {
    const kp = crypto.generateKeyPairSync('ed25519');
    return { ...kp, defaultSigAlg: 'ed25519' };
  }
  if (keyType === 'rsa-1024') {
    const kp = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });
    return { ...kp, defaultSigAlg: 'rsa-sha256' };
  }
  if (keyType === 'rsa-2048') {
    const kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    return { ...kp, defaultSigAlg: 'rsa-sha256' };
  }
  const kp = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  return { ...kp, defaultSigAlg: 'ecdsa-sha256' };
}

function generateX509Certificate({
  subject = { CN: 'example.com', O: 'CertForge' },
  issuer = null,
  issuerPrivateKey = null,
  issuerSigAlg = null,
  keyType = 'ec-p256',
  sigAlg = null,
  notBefore = new Date(Date.now() - 86400 * 1000),
  notAfter = new Date(Date.now() + 90 * 86400 * 1000),
  isCa = false,
  sans = [],
  serialHex = null
} = {}) {
  const kp = generateKeypairForType(keyType);
  const signingKey = issuerPrivateKey || kp.privateKey;
  const effectiveSigAlg = sigAlg || issuerSigAlg || kp.defaultSigAlg;
  const issuerName = issuer || subject;
  const serialBuf = serialHex
    ? Buffer.from(serialHex, 'hex')
    : Buffer.concat([Buffer.from([0x01]), crypto.randomBytes(11)]);
  const spkiDer = kp.publicKey.export({ type: 'spki', format: 'der' });

  const tbs = derSequence([
    derExplicit(0, derInteger(2)), // v3
    derInteger(serialBuf),
    algIdentifierFor(effectiveSigAlg),
    derName(issuerName),
    derSequence([derTime(notBefore), derTime(notAfter)]),
    derName(subject),
    spkiDer,
    buildExtensions({ isCa, sans })
  ]);

  let sigBuf;
  if (effectiveSigAlg === 'ed25519') {
    sigBuf = crypto.sign(null, tbs, signingKey);
  } else if (effectiveSigAlg === 'rsa-sha1') {
    sigBuf = crypto.sign('sha1', tbs, signingKey);
  } else {
    sigBuf = crypto.sign('sha256', tbs, signingKey);
  }

  const certDer = derSequence([
    tbs,
    algIdentifierFor(effectiveSigAlg),
    derBitString(sigBuf, 0)
  ]);

  return {
    pem: derToPem(certDer, 'CERTIFICATE'),
    privateKeyPem: kp.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicKeyPem: kp.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    privateKey: kp.privateKey,
    publicKey: kp.publicKey,
    sigAlg: effectiveSigAlg,
    subject
  };
}

// ---------------- Pure-JS ASN.1 DER Reader for Signature OID ----------------

function readDerElement(buf, offset) {
  if (offset >= buf.length) return null;
  const tag = buf[offset];
  let lenByte = buf[offset + 1];
  let len = 0;
  let headerLen = 2;
  if ((lenByte & 0x80) === 0) {
    len = lenByte;
  } else {
    const numBytes = lenByte & 0x7f;
    headerLen = 2 + numBytes;
    for (let i = 0; i < numBytes; i += 1) {
      len = (len << 8) | buf[offset + 2 + i];
    }
  }
  return {
    tag,
    headerLen,
    contentStart: offset + headerLen,
    contentEnd: offset + headerLen + len,
    totalEnd: offset + headerLen + len
  };
}

function decodeOidBytes(buf) {
  if (!buf || buf.length === 0) return null;
  const first = Math.floor(buf[0] / 40);
  const second = buf[0] % 40;
  const parts = [first, second];
  let val = 0;
  for (let i = 1; i < buf.length; i += 1) {
    val = (val << 7) | (buf[i] & 0x7f);
    if ((buf[i] & 0x80) === 0) {
      parts.push(val);
      val = 0;
    }
  }
  return parts.join('.');
}

function extractSignatureAlgorithmFromDer(rawDer) {
  try {
    const outer = readDerElement(rawDer, 0);
    if (!outer || outer.tag !== 0x30) return { oid: 'unknown', name: 'unknown', hash: 'unknown', weak: false };
    const tbs = readDerElement(rawDer, outer.contentStart);
    if (!tbs) return { oid: 'unknown', name: 'unknown', hash: 'unknown', weak: false };
    const sigAlgSeq = readDerElement(rawDer, tbs.totalEnd);
    if (!sigAlgSeq || sigAlgSeq.tag !== 0x30) return { oid: 'unknown', name: 'unknown', hash: 'unknown', weak: false };
    const oidEl = readDerElement(rawDer, sigAlgSeq.contentStart);
    if (!oidEl || oidEl.tag !== 0x06) return { oid: 'unknown', name: 'unknown', hash: 'unknown', weak: false };
    const oid = decodeOidBytes(rawDer.subarray(oidEl.contentStart, oidEl.contentEnd));
    const info = SIG_OIDS[oid] || { name: `oid:${oid}`, hash: 'unknown', weak: false };
    return { oid, ...info };
  } catch {
    return { oid: 'unknown', name: 'unknown', hash: 'unknown', weak: false };
  }
}

// ---------------- Native Node.js X.509 Inspector ----------------

function splitPemBundle(pemString) {
  const matches = String(pemString || '').match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g);
  return matches || [];
}

function parseDnField(dnString, key) {
  const lines = String(dnString || '').split(/\r?\n/);
  for (const line of lines) {
    const idx = line.indexOf('=');
    if (idx > 0 && line.slice(0, idx).trim() === key) {
      return line.slice(idx + 1).trim();
    }
  }
  return '';
}

function parseSubjectAltNames(sanString) {
  if (!sanString) return [];
  return String(sanString)
    .split(',')
    .map((part) => part.trim())
    .filter(Boolean)
    .map((entry) => {
      const m = entry.match(/^(DNS|IP Address|URI|email):(.*)$/i);
      if (m) {
        return { type: m[1].toUpperCase().replace(' ADDRESS', ''), value: m[2].trim() };
      }
      return { type: 'OTHER', value: entry };
    });
}

function inspectPem(pemString, nowMs = Date.now()) {
  const trimmed = String(pemString || '').trim();
  if (!trimmed) {
    throw new Error('Missing PEM certificate data');
  }
  const x509 = new crypto.X509Certificate(trimmed);
  const validFromMs = Date.parse(x509.validFrom);
  const validToMs = Date.parse(x509.validTo);
  const daysRemaining = Math.floor((validToMs - nowMs) / 86400000);
  const validityDays = Math.max(1, Math.round((validToMs - validFromMs) / 86400000));
  const pubKey = x509.publicKey;
  const keyDetails = pubKey.asymmetricKeyDetails || {};
  const publicKeyAlgorithm = pubKey.asymmetricKeyType || 'unknown';

  let publicKeyBits = null;
  if (publicKeyAlgorithm === 'rsa' || publicKeyAlgorithm === 'rsa-pss') {
    publicKeyBits = keyDetails.modulusLength || null;
  } else if (publicKeyAlgorithm === 'ec') {
    publicKeyBits = EC_CURVE_BITS[keyDetails.namedCurve] || 256;
  } else if (publicKeyAlgorithm === 'ed25519') {
    publicKeyBits = 256;
  } else if (publicKeyAlgorithm === 'ed448') {
    publicKeyBits = 448;
  }

  const sigAlg = extractSignatureAlgorithmFromDer(x509.raw);
  const sans = parseSubjectAltNames(x509.subjectAltName);
  const commonName = parseDnField(x509.subject, 'CN') || (sans[0] ? sans[0].value : 'unknown');
  const organization = parseDnField(x509.subject, 'O') || '';
  const issuerCn = parseDnField(x509.issuer, 'CN') || x509.issuer;
  let selfSigned = false;
  try {
    selfSigned = x509.subject === x509.issuer && x509.verify(x509.publicKey);
  } catch {
    selfSigned = false;
  }

  return {
    commonName,
    organization,
    subject: x509.subject,
    issuer: x509.issuer,
    issuerCn,
    serialNumber: x509.serialNumber,
    fingerprint256: x509.fingerprint256,
    fingerprintSha1: x509.fingerprint,
    validFrom: new Date(validFromMs).toISOString(),
    validTo: new Date(validToMs).toISOString(),
    daysRemaining,
    validityDays,
    isCa: Boolean(x509.ca),
    selfSigned,
    sans: sans.map((s) => s.value),
    sanEntries: sans,
    hasWildcardSan: sans.some((s) => s.value.startsWith('*.')) || commonName.startsWith('*.'),
    publicKeyAlgorithm,
    publicKeyCurve: keyDetails.namedCurve || null,
    publicKeyBits,
    signatureAlgorithm: sigAlg.name,
    signatureAlgorithmOid: sigAlg.oid,
    signatureHash: sigAlg.hash,
    weakSignature: Boolean(sigAlg.weak)
  };
}

function verifyChain(pemBundle, { hostname = null, nowMs = Date.now() } = {}) {
  const blocks = splitPemBundle(pemBundle);
  if (blocks.length === 0) {
    return { valid: false, error: 'NO_CERTIFICATES_IN_PEM', certs: [], chainLinks: [] };
  }
  const x509List = blocks.map((b) => new crypto.X509Certificate(b));
  const inspected = blocks.map((b) => inspectPem(b, nowMs));
  const chainLinks = [];
  let chainValid = true;
  const issues = [];

  for (let i = 0; i < x509List.length; i += 1) {
    const cert = x509List[i];
    const meta = inspected[i];
    if (meta.daysRemaining <= 0) {
      chainValid = false;
      issues.push(`Certificate "${meta.commonName}" is EXPIRED (${meta.daysRemaining}d)`);
    }
    if (i < x509List.length - 1) {
      const issuerCert = x509List[i + 1];
      const issuedOk = cert.checkIssued(issuerCert);
      let sigOk = false;
      try {
        sigOk = cert.verify(issuerCert.publicKey);
      } catch {
        sigOk = false;
      }
      chainLinks.push({
        subjectCn: meta.commonName,
        issuerCn: inspected[i + 1].commonName,
        issuedMatch: issuedOk,
        signatureVerified: sigOk
      });
      if (!issuedOk || !sigOk) {
        chainValid = false;
        issues.push(`Broken chain link between "${meta.commonName}" and "${inspected[i + 1].commonName}"`);
      }
    }
  }

  let hostnameMatch = null;
  if (hostname) {
    const leaf = x509List[0];
    hostnameMatch = Boolean(leaf.checkHost(String(hostname)));
    if (!hostnameMatch) {
      chainValid = false;
      issues.push(`Leaf certificate does not match hostname "${hostname}"`);
    }
  }

  return {
    valid: chainValid && issues.length === 0,
    depth: x509List.length,
    hostnameMatch,
    leaf: inspected[0],
    certs: inspected,
    chainLinks,
    issues
  };
}

function classifyExpiryTier(daysRemaining) {
  if (daysRemaining <= 0) return 'EXPIRED';
  if (daysRemaining <= 7) return 'CRITICAL_7D';
  if (daysRemaining <= 14) return 'URGENT_14D';
  if (daysRemaining <= 30) return 'WARNING_30D';
  if (daysRemaining <= 60) return 'UPCOMING_60D';
  return 'HEALTHY';
}

function evaluateCertPolicy(inspected, certMeta = {}, policy = {}, nowMs = Date.now()) {
  const validToMs = Date.parse(inspected.validTo);
  const daysRemaining = Number.isFinite(validToMs)
    ? Math.floor((validToMs - nowMs) / 86400000)
    : Number(inspected.daysRemaining ?? 0);
  const expiryTier = classifyExpiryTier(daysRemaining);
  const category = certMeta.category || 'TLS_PUBLIC';
  const maxPublicValidityDays = Number(policy.maxPublicValidityDays) || 398;
  const maxInternalValidityDays = Number(policy.maxInternalValidityDays) || 825;
  const minRsaBits = Number(policy.minRsaBits) || 2048;

  const findings = [];

  if (daysRemaining <= 0) {
    findings.push({
      code: 'EXPIRED_CERT',
      severity: 'CRITICAL',
      message: `Certificate expired ${Math.abs(daysRemaining)} day(s) ago`
    });
  } else if (daysRemaining <= 7) {
    findings.push({
      code: 'EXPIRING_CRITICAL_7D',
      severity: 'CRITICAL',
      message: `Certificate expires in ${daysRemaining} day(s) (<= 7d emergency threshold)`
    });
  } else if (daysRemaining <= 14) {
    findings.push({
      code: 'EXPIRING_URGENT_14D',
      severity: 'HIGH',
      message: `Certificate expires in ${daysRemaining} day(s) (<= 14d urgent window)`
    });
  } else if (daysRemaining <= 30) {
    findings.push({
      code: 'EXPIRING_WARNING_30D',
      severity: 'MEDIUM',
      message: `Certificate expires in ${daysRemaining} day(s) (<= 30d renewal window)`
    });
  }

  if (inspected.weakSignature) {
    findings.push({
      code: 'WEAK_SIGNATURE_ALGORITHM',
      severity: 'CRITICAL',
      message: `Deprecated signature algorithm "${inspected.signatureAlgorithm}" violates NIST SP 800-57 & PCI-DSS 4.0`
    });
  }

  if ((inspected.publicKeyAlgorithm === 'rsa' || inspected.publicKeyAlgorithm === 'rsa-pss') && inspected.publicKeyBits && inspected.publicKeyBits < minRsaBits) {
    findings.push({
      code: 'WEAK_RSA_KEY_SIZE',
      severity: 'CRITICAL',
      message: `RSA key size ${inspected.publicKeyBits}-bit is below minimum ${minRsaBits}-bit baseline`
    });
  }

  const maxAllowedDays = category === 'TLS_PUBLIC' ? maxPublicValidityDays : maxInternalValidityDays;
  if (inspected.validityDays && inspected.validityDays > maxAllowedDays && !inspected.isCa) {
    findings.push({
      code: 'EXCESSIVE_VALIDITY_PERIOD',
      severity: 'HIGH',
      message: `Validity ${inspected.validityDays}d exceeds ${category} maximum (${maxAllowedDays}d CA/B Forum / PKI policy)`
    });
  }

  if (inspected.selfSigned && !inspected.isCa && (category === 'TLS_PUBLIC' || category === 'API_CLIENT')) {
    findings.push({
      code: 'SELF_SIGNED_EXTERNAL_LEAF',
      severity: 'HIGH',
      message: `Self-signed leaf certificate detected on ${category} endpoint`
    });
  }

  if (inspected.hasWildcardSan && certMeta.environment === 'production') {
    findings.push({
      code: 'WILDCARD_SAN_RISK',
      severity: 'MEDIUM',
      message: 'Wildcard SAN increases blast radius if private key is compromised'
    });
  }

  let riskScore = 0;
  for (const f of findings) {
    if (f.severity === 'CRITICAL') riskScore += 40;
    else if (f.severity === 'HIGH') riskScore += 22;
    else if (f.severity === 'MEDIUM') riskScore += 12;
    else riskScore += 5;
  }
  riskScore = Math.min(100, riskScore);

  const hasCriticalCrypto = findings.some(
    (f) => f.code === 'WEAK_SIGNATURE_ALGORITHM' || f.code === 'WEAK_RSA_KEY_SIZE'
  );

  let grade = 'A';
  if (riskScore >= 70) grade = 'F';
  else if (riskScore >= 45) grade = 'D';
  else if (riskScore >= 25) grade = 'C';
  else if (riskScore >= 10) grade = 'B';

  return {
    daysRemaining,
    expiryTier,
    findings,
    riskScore,
    grade,
    hasCriticalCrypto,
    compliant: findings.filter((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH').length === 0
  };
}

function probeTlsEndpoint(host, port = 443, options = {}) {
  const safeHost = assertSafeHost(host, { allowLoopback: Boolean(options.allowLoopback) });
  const numericPort = Number(port) || 443;
  if (!Number.isInteger(numericPort) || numericPort < 1 || numericPort > 65535) {
    throw new Error('INVALID_PORT: Port must be between 1 and 65535');
  }
  const timeoutMs = Number(options.timeoutMs) || 5000;
  const servername = options.servername || (net.isIP(safeHost) ? undefined : safeHost);

  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (err, data) => {
      if (settled) return;
      settled = true;
      if (err) reject(err);
      else resolve(data);
    };

    const socket = tls.connect({
      host: safeHost,
      port: numericPort,
      servername,
      rejectUnauthorized: false,
      timeout: timeoutMs
    }, () => {
      try {
        const peer = socket.getPeerCertificate(true);
        if (!peer || !peer.raw) {
          socket.destroy();
          return finish(new Error('TLS_NO_PEER_CERTIFICATE'));
        }
        const pemBlocks = [];
        const seen = new Set();
        let cur = peer;
        while (cur && cur.raw) {
          const fp = cur.fingerprint256 || cur.raw.toString('hex');
          if (seen.has(fp)) break;
          seen.add(fp);
          pemBlocks.push(derToPem(cur.raw, 'CERTIFICATE'));
          if (!cur.issuerCertificate || cur.issuerCertificate === cur) break;
          cur = cur.issuerCertificate;
        }
        const pemBundle = pemBlocks.join('\n');
        const protocol = socket.getProtocol();
        const cipher = socket.getCipher();
        const authorized = socket.authorized;
        const authorizationError = socket.authorizationError || null;
        socket.end();

        const chainReport = verifyChain(pemBundle, { hostname: servername || null });
        const evaluation = evaluateCertPolicy(chainReport.leaf, { category: 'TLS_PUBLIC', environment: 'production' });
        finish(null, {
          host: safeHost,
          port: numericPort,
          servername: servername || null,
          protocol,
          cipher: cipher ? cipher.name : null,
          tlsAuthorizedBySystem: Boolean(authorized),
          authorizationError,
          pemBundle,
          chain: chainReport,
          evaluation,
          probedAt: new Date().toISOString()
        });
      } catch (err) {
        socket.destroy();
        finish(err);
      }
    });

    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      finish(new Error('TLS_PROBE_TIMEOUT'));
    });

    socket.on('error', (err) => {
      finish(new Error(`TLS_PROBE_FAILED: ${err.message}`));
    });
  });
}

module.exports = {
  generateX509Certificate,
  splitPemBundle,
  inspectPem,
  verifyChain,
  classifyExpiryTier,
  evaluateCertPolicy,
  probeTlsEndpoint
};
