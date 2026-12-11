'use strict';

const {
  randomId,
  fingerprintSecret,
  redactSecretHint,
} = require('./security');

const PROVIDER_PATTERNS = Object.freeze([
  {
    id: 'aws_access_key',
    provider: 'aws',
    label: 'AWS Access Key ID',
    severity: 'critical',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    id: 'stripe_live_key',
    provider: 'stripe',
    label: 'Stripe Live Secret/Restricted Key',
    severity: 'critical',
    regex: /\b(?:sk|rk)_live_[0-9a-zA-Z_]{16,99}\b/g,
  },
  {
    id: 'stripe_test_key',
    provider: 'stripe',
    label: 'Stripe Test Secret Key',
    severity: 'medium',
    regex: /\bsk_test_[0-9a-zA-Z_]{16,99}\b/g,
  },
  {
    id: 'github_pat',
    provider: 'github',
    label: 'GitHub Personal Access Token',
    severity: 'critical',
    regex: /\b(?:ghp_[0-9A-Za-z]{20,64}|github_pat_[0-9A-Za-z_]{24,100}|gho_[0-9A-Za-z]{20,64})\b/g,
  },
  {
    id: 'gitlab_pat',
    provider: 'gitlab',
    label: 'GitLab Personal Access Token',
    severity: 'critical',
    regex: /\bglpat-[0-9A-Za-z_-]{16,64}\b/g,
  },
  {
    id: 'slack_token',
    provider: 'slack',
    label: 'Slack Bot/User OAuth Token',
    severity: 'high',
    regex: /\bxox[baprs]-[0-9A-Za-z-]{16,80}\b/g,
  },
  {
    id: 'openai_key',
    provider: 'openai',
    label: 'OpenAI API Key',
    severity: 'critical',
    regex: /\bsk-(?:proj-)?[0-9A-Za-z_-]{20,96}\b/g,
  },
  {
    id: 'anthropic_key',
    provider: 'anthropic',
    label: 'Anthropic API Key',
    severity: 'critical',
    regex: /\bsk-ant-[0-9A-Za-z_-]{20,96}\b/g,
  },
  {
    id: 'google_api_key',
    provider: 'gcp',
    label: 'Google Cloud API Key',
    severity: 'high',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
  },
  {
    id: 'sendgrid_key',
    provider: 'sendgrid',
    label: 'SendGrid API Key',
    severity: 'high',
    regex: /\bSG\.[0-9A-Za-z_-]{16,40}\.[0-9A-Za-z_-]{20,60}\b/g,
  },
  {
    id: 'private_pem_block',
    provider: 'pki',
    label: 'Private Cryptographic Key Block (PEM)',
    severity: 'critical',
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g,
  },
  {
    id: 'jwt_bearer_token',
    provider: 'jwt',
    label: 'Hardcoded JSON Web Token (JWT)',
    severity: 'high',
    regex: /\beyJ[0-9A-Za-z_-]{10,120}\.eyJ[0-9A-Za-z_-]{10,200}\.[0-9A-Za-z_-]{16,128}\b/g,
  },
  {
    id: 'db_uri_credentials',
    provider: 'database',
    label: 'Database URI with Embedded Password',
    severity: 'critical',
    regex: /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[A-Za-z0-9._-]+:[^@\s"']{4,80}@[^\s"']{3,120}\b/g,
  },
  {
    id: 'generic_secret_assignment',
    provider: 'generic',
    label: 'Hardcoded Secret Assignment',
    severity: 'high',
    regex: /\b(?:API_KEY|API_SECRET|CLIENT_SECRET|WEBHOOK_SECRET|AUTH_TOKEN|ACCESS_TOKEN|PRIVATE_TOKEN)\s*[:=]\s*["']?([A-Za-z0-9_./+=-]{12,128})["']?/gi,
  },
]);

const WEAK_SECRET_SUBSTRINGS = [
  'password',
  'changeme',
  'secret123',
  'admin123',
  'qwerty',
  '12345678',
  'letmein',
  'default',
  'testkey',
  'sample',
];

function computeShannonEntropy(input) {
  const s = String(input || '');
  if (!s.length) {
    return {
      length: 0,
      bitsPerChar: 0,
      totalBits: 0,
      charClasses: 0,
      grade: 'weak',
    };
  }
  const freq = new Map();
  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i];
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }
  let h = 0;
  for (const count of freq.values()) {
    const p = count / s.length;
    h -= p * Math.log2(p);
  }
  const bitsPerChar = Math.round(h * 1000) / 1000;
  const totalBits = Math.round(h * s.length * 100) / 100;

  let charClasses = 0;
  if (/[a-z]/.test(s)) charClasses += 1;
  if (/[A-Z]/.test(s)) charClasses += 1;
  if (/[0-9]/.test(s)) charClasses += 1;
  if (/[^a-zA-Z0-9]/.test(s)) charClasses += 1;

  const lower = s.toLowerCase();
  const hasWeakPattern = WEAK_SECRET_SUBSTRINGS.some((w) => lower.includes(w));
  const repeatedChars = /^(.)\1+$/.test(s);

  let grade = 'strong';
  if (hasWeakPattern || repeatedChars || totalBits < 64 || s.length < 16) {
    grade = 'weak';
  } else if (totalBits < 96 || bitsPerChar < 3.2 || charClasses < 2) {
    grade = 'moderate';
  }

  return {
    length: s.length,
    bitsPerChar,
    totalBits,
    charClasses,
    hasWeakPattern,
    grade,
  };
}

function classifyProvider(rawSecret) {
  const s = String(rawSecret || '');
  for (const rule of PROVIDER_PATTERNS) {
    if (rule.id === 'generic_secret_assignment') continue;
    rule.regex.lastIndex = 0;
    if (rule.regex.test(s)) {
      return { patternId: rule.id, provider: rule.provider, label: rule.label, severity: rule.severity };
    }
  }
  return { patternId: 'custom_secret', provider: 'internal', label: 'Custom Secret / Token', severity: 'medium' };
}

function findFingerprintMatches(store, zkFingerprint) {
  const matches = [];
  for (const nhi of store.state.identities) {
    if (nhi.secretFingerprint === zkFingerprint) {
      matches.push({
        identityId: nhi.id,
        name: nhi.name,
        environment: nhi.environment,
        status: nhi.status,
        matchType: 'active_credential',
      });
    } else if (Array.isArray(nhi.previousFingerprints) && nhi.previousFingerprints.includes(zkFingerprint)) {
      matches.push({
        identityId: nhi.id,
        name: nhi.name,
        environment: nhi.environment,
        status: nhi.status,
        matchType: 'retired_credential',
      });
    }
  }
  return matches;
}

function evaluateCandidateSecret(store, rawSecret, opts = {}) {
  const secretStr = String(rawSecret || '').trim();
  const minBits = Number(opts.minEntropyBits ?? store.state.workspace.minEntropyBits ?? 80);
  const entropy = computeShannonEntropy(secretStr);
  const classification = classifyProvider(secretStr);
  const fingerprint = fingerprintSecret(secretStr, store.state.workspace.fingerprintPepper);
  const prefixHint = redactSecretHint(secretStr);
  const registryMatches = findFingerprintMatches(store, fingerprint);

  const issues = [];
  if (entropy.hasWeakPattern) issues.push('Contains predictable or dictionary weak substring');
  if (entropy.length < 16) issues.push(`Secret length (${entropy.length}) is below minimum 16 characters`);
  if (entropy.totalBits < minBits) {
    issues.push(`Effective Shannon entropy (${entropy.totalBits} bits) is below policy floor (${minBits} bits)`);
  }
  if (registryMatches.length > 0) {
    issues.push(`Fingerprint collides with ${registryMatches.length} existing NHI record(s)`);
  }

  return {
    fingerprint,
    prefixHint,
    entropy,
    classification,
    registryMatches,
    meetsPolicy: issues.length === 0,
    issues,
  };
}

function scanTextForLeaks(store, { content, source = 'inline_snippet', createFindings = false, actor = 'system' }) {
  const text = String(content || '');
  if (text.length > 512000) {
    const err = new Error('Scan payload exceeds 512KB limit');
    err.statusCode = 413;
    err.code = 'SCAN_PAYLOAD_TOO_LARGE';
    throw err;
  }

  const lines = text.split(/\r?\n/);
  const seenFingerprints = new Set();
  const detections = [];
  const pepper = store.state.workspace.fingerprintPepper;

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx += 1) {
    const line = lines[lineIdx];
    if (!line || line.length > 8192) continue;

    for (const rule of PROVIDER_PATTERNS) {
      rule.regex.lastIndex = 0;
      let match;
      while ((match = rule.regex.exec(line)) !== null) {
        const rawMatch = match[1] || match[0];
        if (!rawMatch || rawMatch.length < 10) continue;
        const fp = fingerprintSecret(rawMatch, pepper);
        const dedupKey = `${rule.id}:${fp}`;
        if (seenFingerprints.has(dedupKey)) continue;
        seenFingerprints.add(dedupKey);

        const entropy = computeShannonEntropy(rawMatch);
        const registryMatches = findFingerprintMatches(store, fp);
        detections.push({
          detectionId: randomId('det_', 6),
          ruleId: rule.id,
          provider: rule.provider,
          label: rule.label,
          severity: registryMatches.some((m) => m.environment === 'production') ? 'critical' : rule.severity,
          line: lineIdx + 1,
          redactedPreview: redactSecretHint(rawMatch),
          fingerprint: fp,
          entropyBits: entropy.totalBits,
          entropyGrade: entropy.grade,
          matchedIdentities: registryMatches,
        });
      }
    }
  }

  const scanRecord = {
    id: randomId('scn_', 8),
    source: String(source || 'inline_snippet').slice(0, 160),
    scannedAt: new Date().toISOString(),
    scannedBy: typeof actor === 'object' ? (actor.email || actor.name || actor.id || 'system') : String(actor || 'system'),
    linesScanned: lines.length,
    detectionCount: detections.length,
    criticalCount: detections.filter((d) => d.severity === 'critical').length,
    detections,
  };

  store.state.scanHistory.unshift(scanRecord);
  if (store.state.scanHistory.length > 100) {
    store.state.scanHistory = store.state.scanHistory.slice(0, 100);
  }

  const createdFindings = [];
  if (createFindings && detections.length > 0) {
    for (const det of detections) {
      const targetNhi = det.matchedIdentities[0]?.identityId || null;
      const finding = {
        id: randomId('fnd_', 8),
        identityId: targetNhi,
        category: 'secret_leak',
        severity: det.severity,
        status: 'open',
        title: `Leaked ${det.label} detected in ${scanRecord.source} (line ${det.line})`,
        description: `Zero-knowledge leak scan matched ${det.redactedPreview} (${det.fingerprint.slice(0, 18)}...) with ${det.entropyBits} bits entropy.`,
        remediation: targetNhi
          ? 'Immediately trigger KeyForge Kill-Switch or emergency dual-stage rotation and purge leaked commit/artifact.'
          : 'Revoke leaked secret at upstream provider and register replacement NHI under KeyForge lifecycle tracking.',
        fingerprint: det.fingerprint,
        source: scanRecord.source,
        createdAt: scanRecord.scannedAt,
        resolvedAt: null,
        internalNotes: `Detected by scan ${scanRecord.id} at line ${det.line}`,
      };
      store.state.findings.unshift(finding);
      createdFindings.push(finding);
    }
  }

  store.appendAudit('scanner.executed', actor, {
    scanId: scanRecord.id,
    source: scanRecord.source,
    detectionCount: scanRecord.detectionCount,
    criticalCount: scanRecord.criticalCount,
    findingsCreated: createdFindings.length,
  });
  store.save();

  return {
    scan: scanRecord,
    createdFindings,
  };
}

module.exports = {
  PROVIDER_PATTERNS,
  computeShannonEntropy,
  classifyProvider,
  findFingerprintMatches,
  evaluateCandidateSecret,
  scanTextForLeaks,
};
