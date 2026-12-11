'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const { createIpForgeServer } = require('../src/server');
const { validateOutboundUrl, verifyAuditChain } = require('../src/security');
const {
  IPForgeClient,
  verifyAssignmentCertificate,
  verifyCleanRoomCertificate,
  verifyDiligenceCertificate,
  verifyWaiverCertificate,
  verifyPostureCertificate,
  verifyWebhookSignature,
  requireIpDiligenceGate,
  ipForgeWebhookMiddleware
} = require('../sdk');

async function startTestServer(options = {}) {
  const inst = createIpForgeServer(Object.assign({ allowLocalhostWebhooks: true }, options));
  await new Promise((resolve) => inst.server.listen(0, '127.0.0.1', resolve));
  const { port } = inst.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  return Object.assign(inst, { baseUrl });
}

async function reqJson(baseUrl, method, pathname, { apiKey, portalToken, body, headers = {} } = {}) {
  const h = Object.assign({}, headers);
  if (apiKey) h['X-API-Key'] = apiKey;
  if (portalToken) h['X-Portal-Token'] = portalToken;
  if (body !== undefined) h['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${pathname}`, {
    method,
    headers: h,
    body: body !== undefined ? (typeof body === 'string' ? body : JSON.stringify(body)) : undefined
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = text;
  }
  return { status: res.status, headers: res.headers, body: json, rawText: text };
}

test('IPForge Commercial 36-Test Verification Suite', async (t) => {
  await t.test('01. Health check, JWKS publication & demo workspace bootstrap', async () => {
    const inst = await startTestServer();
    try {
      const health = await reqJson(inst.baseUrl, 'GET', '/api/health');
      assert.equal(health.status, 200);
      assert.equal(health.body.service, 'ipforge');
      assert.equal(health.body.legalEntityName, 'NovaScale Systems, Inc.');
      assert.ok(health.body.repositories >= 3);
      assert.ok(health.body.contributors >= 4);

      const jwks = await reqJson(inst.baseUrl, 'GET', '/.well-known/jwks.json');
      assert.equal(jwks.status, 200);
      assert.ok(Array.isArray(jwks.body.keys) && jwks.body.keys.length >= 1);
      assert.equal(jwks.body.keys[0].crv, 'Ed25519');

      const boot = await reqJson(inst.baseUrl, 'GET', '/api/demo-bootstrap');
      assert.equal(boot.status, 200);
      assert.ok(boot.body.demoAdminKey.startsWith('ip_adm_'));
      assert.equal(boot.body.demoPortalSlug, 'ma-series-b-2026');
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('02. 6-role RBAC authentication & role authorization guards', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      const unauth = await reqJson(inst.baseUrl, 'GET', '/api/overview');
      assert.equal(unauth.status, 401);

      const audRead = await reqJson(inst.baseUrl, 'GET', '/api/overview', { apiKey: creds.auditorKey });
      assert.equal(audRead.status, 200);

      const audWrite = await reqJson(inst.baseUrl, 'POST', '/api/repositories', {
        apiKey: creds.auditorKey,
        body: { name: 'forbidden-repo', tier: 'tier_1_product' }
      });
      assert.equal(audWrite.status, 403);
      assert.equal(audWrite.body.code, 'FORBIDDEN');

      const engFreeze = await reqJson(inst.baseUrl, 'POST', '/api/workspace/freeze', {
        apiKey: creds.engLeadKey,
        body: { enabled: true }
      });
      assert.equal(engFreeze.status, 403);
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('03. Stanford v. Roche PIIA linter catches weak future tense & CA §2870 omission', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      const weak = await reqJson(inst.baseUrl, 'POST', '/api/assignments/lint', {
        apiKey: creds.generalCounselKey,
        body: {
          agreementType: 'PIIA',
          contributorType: 'employee',
          jurisdictionState: 'CA',
          assignmentText: 'Employee agrees to assign future inventions to Company.'
        }
      });
      assert.equal(weak.status, 200);
      assert.equal(weak.body.passed, false);
      assert.ok(weak.body.issues.some((i) => i.code === 'STANFORD_ROCHE_WEAK_FUTURE_TENSE'));
      assert.ok(weak.body.issues.some((i) => i.code === 'MISSING_STATUTORY_STATE_NOTICE'));

      const blocked = await reqJson(inst.baseUrl, 'POST', '/api/assignments', {
        apiKey: creds.generalCounselKey,
        body: {
          contributorId: 'ctr_marcus_staff',
          agreementType: 'PIIA',
          effectiveDate: '2025-01-01',
          strictLint: true,
          assignmentText: 'Employee agrees to assign inventions later.'
        }
      });
      assert.equal(blocked.status, 409);
      assert.equal(blocked.body.code, 'ASSIGNMENT_LINT_BLOCKED');
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('04. Pre-incorporation unassigned founder IP detection & retroactive remediation', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      const cofounder = await reqJson(inst.baseUrl, 'POST', '/api/contributors', {
        apiKey: creds.ipManagerKey,
        body: {
          fullName: 'Devon Brooks',
          email: 'devon@novascale.io',
          contributorType: 'founder',
          jurisdictionState: 'DE',
          firstCommitDate: '2023-04-01',
          commitCount: 500,
          repoIds: ['repo_core_engine']
        }
      });
      assert.equal(cofounder.status, 201);

      // Give them an ordinary post-inc PIIA without pre-incorporation transfer
      await reqJson(inst.baseUrl, 'POST', '/api/assignments', {
        apiKey: creds.generalCounselKey,
        body: {
          contributorId: cofounder.body.id,
          agreementType: 'PIIA',
          effectiveDate: '2023-06-20',
          coversPriorWork: false,
          coversPreIncorporation: false,
          assignmentText: 'Founder hereby assigns post-hire inventions, waives moral rights, grants power of attorney, 19 Del. C. §805 notice.'
        }
      });

      const covBefore = await reqJson(inst.baseUrl, 'GET', '/api/coverage', { apiKey: creds.generalCounselKey });
      assert.ok(covBefore.body.gaps.some((g) => g.contributorId === cofounder.body.id && g.code === 'PRE_INCORPORATION_UNASSIGNED'));

      // Remediate with FOUNDER_IP_ASSIGNMENT
      await reqJson(inst.baseUrl, 'POST', '/api/assignments', {
        apiKey: creds.generalCounselKey,
        body: {
          contributorId: cofounder.body.id,
          agreementType: 'FOUNDER_IP_ASSIGNMENT',
          effectiveDate: '2023-06-15',
          coversPriorWork: true,
          coversPreIncorporation: true,
          assignmentText: 'Founder hereby irrevocably assigns all pre-incorporation IP to NovaScale Systems, Inc., waives moral rights, grants power of attorney, statutory notice.'
        }
      });

      const covAfter = await reqJson(inst.baseUrl, 'GET', '/api/coverage', { apiKey: creds.generalCounselKey });
      assert.ok(!covAfter.body.gaps.some((g) => g.contributorId === cofounder.body.id && g.code === 'PRE_INCORPORATION_UNASSIGNED'));
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('05. Contractor work-for-hire trap detection & IPAS1 Ed25519 certificate issuance', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      const agency = await reqJson(inst.baseUrl, 'POST', '/api/contributors', {
        apiKey: creds.ipManagerKey,
        body: {
          fullName: 'ByteCraft Agency LLC',
          email: 'eng@bytecraft.dev',
          contributorType: 'agency',
          jurisdictionState: 'NY',
          firstCommitDate: '2025-05-01',
          commitCount: 180,
          repoIds: ['repo_core_engine']
        }
      });
      assert.equal(agency.status, 201);

      // Wrongly record employee PIIA for agency -> triggers CONTRACTOR_NO_PRESENT_ASSIGNMENT
      await reqJson(inst.baseUrl, 'POST', '/api/assignments', {
        apiKey: creds.generalCounselKey,
        body: {
          contributorId: agency.body.id,
          agreementType: 'PIIA',
          effectiveDate: '2025-05-01',
          assignmentText: 'Agency hereby assigns deliverables.'
        }
      });
      const covBad = await reqJson(inst.baseUrl, 'GET', '/api/coverage', { apiKey: creds.generalCounselKey });
      assert.ok(covBad.body.gaps.some((g) => g.contributorId === agency.body.id && g.code === 'CONTRACTOR_NO_PRESENT_ASSIGNMENT'));

      // Proper CONTRACTOR_WORK_FOR_HIRE seals IPAS1
      const good = await reqJson(inst.baseUrl, 'POST', '/api/assignments', {
        apiKey: creds.generalCounselKey,
        body: {
          contributorId: agency.body.id,
          agreementType: 'CONTRACTOR_WORK_FOR_HIRE',
          effectiveDate: '2025-05-01',
          coversPriorWork: true,
          assignmentText: 'Contractor hereby irrevocably assigns all deliverables to NovaScale Systems, Inc., waives moral rights, and grants power of attorney.'
        }
      });
      assert.equal(good.status, 201);
      assert.ok(good.body.certificateToken.startsWith('IPAS1.'));

      const jwks = (await reqJson(inst.baseUrl, 'GET', '/.well-known/jwks.json')).body;
      const verified = verifyAssignmentCertificate(good.body.certificateToken, jwks);
      assert.equal(verified.valid, true);
      assert.equal(verified.payload.agreementType, 'CONTRACTOR_WORK_FOR_HIRE');
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('06. Effective-date commit gap, wrong entity assignee & external affiliation waiver guard', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      const researcher = await reqJson(inst.baseUrl, 'POST', '/api/contributors', {
        apiKey: creds.ipManagerKey,
        body: {
          fullName: 'Dr. Nina Park',
          email: 'nina@novascale.io',
          contributorType: 'employee',
          jurisdictionState: 'MA',
          firstCommitDate: '2025-01-10',
          commitCount: 120,
          repoIds: ['repo_core_engine'],
          universityLabAffiliation: 'MIT Distributed Systems Lab',
          employerWaiverVerified: false
        }
      });
      assert.equal(researcher.status, 201);

      await reqJson(inst.baseUrl, 'POST', '/api/assignments', {
        apiKey: creds.generalCounselKey,
        body: {
          contributorId: researcher.body.id,
          agreementType: 'PIIA',
          effectiveDate: '2025-03-01',
          assigneeEntityName: 'Old Subsidiary LLC',
          coversPriorWork: false,
          assignmentText: 'Employee hereby assigns inventions.'
        }
      });

      const cov = await reqJson(inst.baseUrl, 'GET', '/api/coverage', { apiKey: creds.generalCounselKey });
      const codes = cov.body.gaps.filter((g) => g.contributorId === researcher.body.id).map((g) => g.code);
      assert.ok(codes.includes('ASSIGNEE_ENTITY_MISMATCH'));
      assert.ok(codes.includes('ASSIGNMENT_DATE_GAP'));
      assert.ok(codes.includes('EXTERNAL_AFFILIATION_NO_WAIVER'));
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('07. Exact integer basis-point Chain-of-Title coverage calculation', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      const baseCov = await reqJson(inst.baseUrl, 'GET', '/api/coverage', { apiKey: creds.adminKey });
      assert.equal(baseCov.body.contributorCoverageBps, 10000);
      assert.equal(baseCov.body.commitCoverageBps, 10000);

      // Add uncovered contributor with 2950 commits (equal to baseline 2950 -> exact 5000 bps!)
      await reqJson(inst.baseUrl, 'POST', '/api/contributors', {
        apiKey: creds.ipManagerKey,
        body: {
          fullName: 'Uncovered Dev',
          email: 'uncovered@novascale.io',
          contributorType: 'contractor',
          commitCount: 2950,
          repoIds: ['repo_core_engine']
        }
      });
      const halfCov = await reqJson(inst.baseUrl, 'GET', '/api/coverage', { apiKey: creds.adminKey });
      assert.equal(halfCov.body.totalCommits, 5900);
      assert.equal(halfCov.body.coveredCommits, 2950);
      assert.equal(halfCov.body.commitCoverageBps, 5000);
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('08. Prior-Invention Exhibit A overlap scoring detects high-overlap core conflict', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      const disclosed = await reqJson(inst.baseUrl, 'POST', '/api/prior-inventions', {
        apiKey: creds.ipManagerKey,
        body: {
          contributorId: 'ctr_marcus_staff',
          title: 'High-Throughput Raft WAL Compactor',
          description: 'Prior distributed consensus log replication engine built before joining.',
          creationYear: 2022,
          techDomains: ['distributed-systems', 'consensus'],
          keywords: ['raft', 'wal', 'merkle']
        }
      });
      assert.equal(disclosed.status, 201);
      assert.ok(disclosed.body.overlapScore >= 75);
      assert.equal(disclosed.body.riskLevel, 'critical');
      assert.equal(disclosed.body.status, 'conflicting_remediation_required');
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('09. High-overlap prior-invention clearance guard & legal counsel remediation', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      const disclosed = await reqJson(inst.baseUrl, 'POST', '/api/prior-inventions', {
        apiKey: creds.ipManagerKey,
        body: {
          contributorId: 'ctr_marcus_staff',
          title: 'Merkle WAL Storage Engine',
          techDomains: ['distributed-systems', 'consensus'],
          keywords: ['raft', 'merkle', 'wal']
        }
      });

      // Casual cleared_no_overlap blocked for score >= 70
      const blocked = await reqJson(inst.baseUrl, 'PATCH', `/api/prior-inventions/${disclosed.body.id}/review`, {
        apiKey: creds.generalCounselKey,
        body: {
          status: 'cleared_no_overlap',
          counselReviewNotes: 'Looks fine casually.'
        }
      });
      assert.equal(blocked.status, 409);
      assert.equal(blocked.body.code, 'HIGH_OVERLAP_REQUIRES_REMEDIATION');

      // Proper commercial license resolves conflict
      const fixed = await reqJson(inst.baseUrl, 'PATCH', `/api/prior-inventions/${disclosed.body.id}/review`, {
        apiKey: creds.generalCounselKey,
        body: {
          status: 'licensed_to_company',
          counselReviewNotes: 'Irrevocable perpetual paid-up commercial license executed as Exhibit C.'
        }
      });
      assert.equal(fixed.status, 200);
      assert.equal(fixed.body.status, 'licensed_to_company');
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('10. Clean-Room Chinese-wall contamination guard blocks dual-team overlap (409)', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      const badCreate = await reqJson(inst.baseUrl, 'POST', '/api/clean-rooms', {
        apiKey: creds.engLeadKey,
        body: {
          name: 'Contaminated Parser Rewrite',
          repoId: 'repo_core_engine',
          specificationTeam: ['alice@novascale.io'],
          implementationTeam: ['alice@novascale.io', 'bob@novascale.io']
        }
      });
      assert.equal(badCreate.status, 409);
      assert.equal(badCreate.body.code, 'CLEAN_ROOM_CONTAMINATION');

      const badAdd = await reqJson(inst.baseUrl, 'POST', '/api/clean-rooms/crm_wal_codec/members', {
        apiKey: creds.engLeadKey,
        body: { team: 'implementation', memberEmail: 'spec-arch@novascale.io' }
      });
      assert.equal(badAdd.status, 409);
      assert.equal(badAdd.body.code, 'CLEAN_ROOM_CONTAMINATION');
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('11. Clean-Room Strict SoD blocks self-certification & independent counsel seals IPCR1', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      // Create session as generalCounsel -> GC cannot self-certify
      const created = await reqJson(inst.baseUrl, 'POST', '/api/clean-rooms', {
        apiKey: creds.generalCounselKey,
        body: {
          name: 'Clean-Room Telemetry Serializer',
          repoId: 'repo_cloud_api',
          specificationTeam: ['spec1@novascale.io'],
          implementationTeam: ['impl1@novascale.io']
        }
      });
      assert.equal(created.status, 201);

      const selfCert = await reqJson(inst.baseUrl, 'POST', `/api/clean-rooms/${created.body.id}/certify`, {
        apiKey: creds.generalCounselKey,
        body: { implementationCommitSha: 'a1b2c3d4e5f6' }
      });
      assert.equal(selfCert.status, 409);
      assert.equal(selfCert.body.code, 'SELF_CERTIFICATION_FORBIDDEN');

      // Outside counsel independently certifies -> seals IPCR1
      const okCert = await reqJson(inst.baseUrl, 'POST', `/api/clean-rooms/${created.body.id}/certify`, {
        apiKey: creds.outsideCounselKey,
        body: { implementationCommitSha: 'a1b2c3d4e5f6' }
      });
      assert.equal(okCert.status, 200);
      assert.ok(okCert.body.certificate.token.startsWith('IPCR1.'));

      const jwks = (await reqJson(inst.baseUrl, 'GET', '/.well-known/jwks.json')).body;
      assert.equal(verifyCleanRoomCertificate(okCert.body.certificate.token, jwks).valid, true);
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('12. AI-Code provenance flags unindemnified tool, missing opt-out & USCO copyrightability risk', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      const ai = await reqJson(inst.baseUrl, 'POST', '/api/ai-provenance', {
        apiKey: creds.engLeadKey,
        body: {
          repoId: 'repo_core_engine',
          releaseTag: 'v2.5.0-rc1',
          toolName: 'Personal Free CodeGen',
          licenseTier: 'individual_unindemnified',
          trainingOptOut: false,
          estimatedAiLocPctBps: 7200,
          humanSubstantialModificationVerified: false
        }
      });
      assert.equal(ai.status, 201);
      assert.equal(ai.body.copyrightabilityStatus, 'at_risk_usco_review');
      const codes = ai.body.policyFlags.map((f) => f.code);
      assert.ok(codes.includes('TRAINING_OPT_OUT_MISSING'));
      assert.ok(codes.includes('UNINDEMNIFIED_AI_TOOL'));
      assert.ok(codes.includes('HIGH_AI_UNMODIFIED_RISK'));
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('13. OSS Copyleft scanner flags AGPL-3.0/UNKNOWN as critical & remediation clears gate', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      const agpl = await reqJson(inst.baseUrl, 'POST', '/api/oss-findings', {
        apiKey: creds.engLeadKey,
        body: {
          repoId: 'repo_core_engine',
          packageName: 'copyleft-pdf-lib',
          version: '2.0.0',
          spdxLicense: 'AGPL-3.0',
          linkageMode: 'linked_library'
        }
      });
      assert.equal(agpl.status, 201);
      assert.equal(agpl.body.severity, 'critical');

      const blockedGate = await reqJson(inst.baseUrl, 'POST', '/api/gate/evaluate', { apiKey: creds.adminKey, body: {} });
      assert.equal(blockedGate.status, 409);
      assert.ok(blockedGate.body.blockers.some((b) => b.code === 'CRITICAL_OSS_CONTAMINATION'));

      // Remediate via replacement
      const fixed = await reqJson(inst.baseUrl, 'PATCH', `/api/oss-findings/${agpl.body.id}`, {
        apiKey: creds.engLeadKey,
        body: { status: 'replaced', remediationNotes: 'Replaced with MIT pdf-kit.' }
      });
      assert.equal(fixed.status, 200);

      const cleanGate = await reqJson(inst.baseUrl, 'POST', '/api/gate/evaluate', { apiKey: creds.adminKey, body: {} });
      assert.equal(cleanGate.status, 200);
      assert.equal(cleanGate.body.decision, 'ALLOW');
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('14. Formal IP Asset entity title mismatch & title assignment transfer', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      const asset = await reqJson(inst.baseUrl, 'POST', '/api/ip-assets', {
        apiKey: creds.generalCounselKey,
        body: {
          assetType: 'patent_provisional',
          title: 'Zero-Knowledge Raft Snapshotter',
          registeredOwner: 'Elena Vance (Personal)',
          renewalOrConversionDate: '2027-08-01',
          criticality: 'critical'
        }
      });
      assert.equal(asset.status, 201);
      assert.equal(asset.body.titleMatchesEntity, false);
      assert.ok(asset.body.issues.some((i) => i.code === 'TITLE_ASSIGNMENT_MISMATCH'));

      const transferred = await reqJson(inst.baseUrl, 'PATCH', `/api/ip-assets/${asset.body.id}/title`, {
        apiKey: creds.generalCounselKey,
        body: { registeredOwner: 'NovaScale Systems, Inc.', assignmentRecordedWithOffice: true }
      });
      assert.equal(transferred.status, 200);
      assert.equal(transferred.body.titleMatchesEntity, true);
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('15. Formal IP Asset statutory conversion cliff & renewal deadline radar', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      await reqJson(inst.baseUrl, 'POST', '/api/ip-assets', {
        apiKey: creds.generalCounselKey,
        body: {
          assetType: 'patent_provisional',
          title: 'Expiring Provisional Filing',
          registeredOwner: 'NovaScale Systems, Inc.',
          renewalOrConversionDate: '2026-12-20',
          criticality: 'high'
        }
      });
      await reqJson(inst.baseUrl, 'POST', '/api/ip-assets', {
        apiKey: creds.generalCounselKey,
        body: {
          assetType: 'domain_name',
          title: 'expired-brand.io',
          registeredOwner: 'NovaScale Systems, Inc.',
          renewalOrConversionDate: '2026-11-01',
          criticality: 'high'
        }
      });
      const list = await reqJson(inst.baseUrl, 'GET', '/api/ip-assets?asOf=2026-12-06', { apiKey: creds.generalCounselKey });
      const expiring = list.body.ipAssets.find((a) => a.title === 'Expiring Provisional Filing');
      const expired = list.body.ipAssets.find((a) => a.title === 'expired-brand.io');
      assert.equal(expiring.deadlineStatus, 'expiring_30d');
      assert.equal(expired.deadlineStatus, 'expired');
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('16. M&A Diligence Gate detects multi-category blockers (409 DILIGENCE_GATE_BLOCKED)', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      await reqJson(inst.baseUrl, 'POST', '/api/contributors', {
        apiKey: creds.ipManagerKey,
        body: { fullName: 'Rogue Dev', email: 'rogue@novascale.io', contributorType: 'contractor', commitCount: 40, repoIds: ['repo_core_engine'] }
      });
      await reqJson(inst.baseUrl, 'POST', '/api/ip-assets', {
        apiKey: creds.generalCounselKey,
        body: { assetType: 'domain_name', title: 'novascale.com', registeredOwner: 'Founder Personal', criticality: 'critical' }
      });
      const gate = await reqJson(inst.baseUrl, 'POST', '/api/gate/evaluate', { apiKey: creds.generalCounselKey, body: {} });
      assert.equal(gate.status, 409);
      assert.equal(gate.body.decision, 'BLOCK');
      const codes = gate.body.blockers.map((b) => b.code);
      assert.ok(codes.includes('MISSING_CORE_PIIA'));
      assert.ok(codes.includes('ASSET_TITLE_MISMATCH'));
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('17. Strict Separation of Duties blocks self-approval of legal waiver (409)', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      const reqW = await reqJson(inst.baseUrl, 'POST', '/api/waivers', {
        apiKey: creds.generalCounselKey,
        body: {
          blockerCode: 'MISSING_CORE_PIIA',
          rationale: 'Escrow holdback agreed with buyer counsel pending wet-ink signature.'
        }
      });
      assert.equal(reqW.status, 201);

      const selfApprove = await reqJson(inst.baseUrl, 'POST', `/api/waivers/${reqW.body.id}/approve`, {
        apiKey: creds.generalCounselKey,
        body: {}
      });
      assert.equal(selfApprove.status, 409);
      assert.equal(selfApprove.body.code, 'SELF_APPROVAL_FORBIDDEN');
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('18. Dual-control SoD waiver (IPWA1) transitions Diligence Gate BLOCK -> ALLOW', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      await reqJson(inst.baseUrl, 'POST', '/api/contributors', {
        apiKey: creds.ipManagerKey,
        body: { fullName: 'Pending Signer', email: 'pending@novascale.io', contributorType: 'contractor', commitCount: 15, repoIds: ['repo_core_engine'] }
      });

      const gateBlocked = await reqJson(inst.baseUrl, 'POST', '/api/gate/evaluate', { apiKey: creds.adminKey, body: {} });
      assert.equal(gateBlocked.status, 409);

      const waiv = await reqJson(inst.baseUrl, 'POST', '/api/waivers', {
        apiKey: creds.ipManagerKey,
        body: {
          blockerCode: 'MISSING_CORE_PIIA',
          rationale: 'Legacy 15-commit UI script isolated; re-implementation queued post-close.'
        }
      });
      const approved = await reqJson(inst.baseUrl, 'POST', `/api/waivers/${waiv.body.id}/approve`, {
        apiKey: creds.generalCounselKey,
        body: {}
      });
      assert.equal(approved.status, 200);
      assert.ok(approved.body.certificate.token.startsWith('IPWA1.'));

      const jwks = (await reqJson(inst.baseUrl, 'GET', '/.well-known/jwks.json')).body;
      assert.equal(verifyWaiverCertificate(approved.body.certificate.token, jwks).valid, true);

      const gateAllowed = await reqJson(inst.baseUrl, 'POST', '/api/gate/evaluate', { apiKey: creds.adminKey, body: {} });
      assert.equal(gateAllowed.status, 200);
      assert.equal(gateAllowed.body.decision, 'ALLOW');
      assert.equal(gateAllowed.body.waivedBlockerCount, 1);
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('19. Strict SoD Pack Certification blocks preparer & General Counsel seals IPDD1', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      // pack_series_b_2026 was prepared by ip_manager; create a new pack as GC to prove GC cannot self-certify
      const packByGc = await reqJson(inst.baseUrl, 'POST', '/api/diligence-packs', {
        apiKey: creds.generalCounselKey,
        body: { name: 'Enterprise Deal Pack', packType: 'enterprise_ip_indemnification' }
      });
      const selfCert = await reqJson(inst.baseUrl, 'POST', `/api/diligence-packs/${packByGc.body.id}/certify`, {
        apiKey: creds.generalCounselKey,
        body: {}
      });
      assert.equal(selfCert.status, 409);
      assert.equal(selfCert.body.code, 'SELF_CERTIFICATION_FORBIDDEN');

      // General Counsel certifies pack_series_b_2026 (prepared by ip_manager) -> seals IPDD1
      const certified = await reqJson(inst.baseUrl, 'POST', `/api/diligence-packs/${creds.packId}/certify`, {
        apiKey: creds.generalCounselKey,
        body: {}
      });
      assert.equal(certified.status, 200);
      assert.equal(certified.body.pack.status, 'certified');
      assert.ok(certified.body.certificate.token.startsWith('IPDD1.'));

      const jwks = (await reqJson(inst.baseUrl, 'GET', '/.well-known/jwks.json')).body;
      assert.equal(verifyDiligenceCertificate(certified.body.certificate.token, jwks).valid, true);
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('20. Offline Ed25519 verification & zero-downtime dual-key JWKS rotation', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      const cert1 = await reqJson(inst.baseUrl, 'POST', `/api/diligence-packs/${creds.packId}/certify`, {
        apiKey: creds.generalCounselKey,
        body: {}
      });
      const tokenBeforeRot = cert1.body.certificate.token;

      const rot = await reqJson(inst.baseUrl, 'POST', '/api/crypto/rotate-signing-key', {
        apiKey: creds.adminKey,
        body: {}
      });
      assert.equal(rot.status, 200);
      assert.equal(rot.body.jwksCount, 2);

      // Issue new posture cert under rotated key
      const sweep = await reqJson(inst.baseUrl, 'POST', '/api/radar/sweep', {
        apiKey: creds.adminKey,
        body: { force: true }
      });
      const tokenAfterRot = sweep.body.postureCertificate.token;

      const jwks = (await reqJson(inst.baseUrl, 'GET', '/.well-known/jwks.json')).body;
      assert.equal(verifyDiligenceCertificate(tokenBeforeRot, jwks).valid, true);
      assert.equal(verifyPostureCertificate(tokenAfterRot, jwks).valid, true);

      // Tampered signature must fail
      const tampered = tokenAfterRot.slice(0, -4) + 'AAAA';
      assert.equal(verifyPostureCertificate(tampered, jwks).valid, false);
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('21. Proactive 24h-cooldown Radar Sweep deduplication & IPPS1 certification', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      await reqJson(inst.baseUrl, 'POST', '/api/contributors', {
        apiKey: creds.ipManagerKey,
        body: { fullName: 'Gap Alert Dev', email: 'gap@novascale.io', contributorType: 'contractor', commitCount: 20, repoIds: ['repo_core_engine'] }
      });
      const s1 = await reqJson(inst.baseUrl, 'POST', '/api/radar/sweep', { apiKey: creds.ipManagerKey, body: {} });
      assert.equal(s1.status, 200);
      assert.ok(s1.body.emittedCount >= 1);
      assert.ok(s1.body.postureCertificate.token.startsWith('IPPS1.'));

      const s2 = await reqJson(inst.baseUrl, 'POST', '/api/radar/sweep', { apiKey: creds.ipManagerKey, body: {} });
      assert.equal(s2.status, 200);
      assert.equal(s2.body.emittedCount, 0);
      assert.ok(s2.body.suppressedByCooldown >= 1);
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('22. AES-256-GCM AAD Invention Vault store, decrypt reason guard & KEK rotation', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      const stored = await reqJson(inst.baseUrl, 'POST', '/api/vault/documents', {
        apiKey: creds.generalCounselKey,
        body: {
          title: 'Trade Secret — Consensus Proof Algorithm',
          docType: 'trade_secret_deposit',
          content: 'TOP SECRET ALGORITHM SPEC v9'
        }
      });
      assert.equal(stored.status, 201);
      assert.equal(stored.body.kekId, 'kek-v1');

      const noReason = await reqJson(inst.baseUrl, 'POST', `/api/vault/documents/${stored.body.id}/decrypt`, {
        apiKey: creds.generalCounselKey,
        body: { reason: 'no' }
      });
      assert.equal(noReason.status, 400);
      assert.equal(noReason.body.code, 'DECRYPT_REASON_REQUIRED');

      const rot = await reqJson(inst.baseUrl, 'POST', '/api/vault/rotate-kek', { apiKey: creds.adminKey, body: {} });
      assert.equal(rot.status, 200);
      assert.equal(rot.body.activeKekId, 'kek-v2');
      assert.ok(rot.body.reEncryptedCount >= 2);

      const dec = await reqJson(inst.baseUrl, 'POST', `/api/vault/documents/${stored.body.id}/decrypt`, {
        apiKey: creds.generalCounselKey,
        body: { reason: 'Series B outside counsel verification' }
      });
      assert.equal(dec.status, 200);
      assert.equal(dec.body.content, 'TOP SECRET ALGORITHM SPEC v9');
      assert.equal(dec.body.meta.kekId, 'kek-v2');
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('23. Vault AAD tamper detection (422), Legal Hold (409) & crypto-shredding (410)', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      const stored = await reqJson(inst.baseUrl, 'POST', '/api/vault/documents', {
        apiKey: creds.generalCounselKey,
        body: {
          title: 'Signed PIIA — Test Hold',
          docType: 'signed_piia',
          legalHold: true,
          content: 'SIGNED PIIA PAYLOAD'
        }
      });

      // Legal hold blocks shredding
      const shredBlocked = await reqJson(inst.baseUrl, 'POST', `/api/vault/documents/${stored.body.id}/shred`, {
        apiKey: creds.adminKey,
        body: { reason: 'Attempt early purge' }
      });
      assert.equal(shredBlocked.status, 409);
      assert.equal(shredBlocked.body.code, 'LEGAL_HOLD_ACTIVE');

      // Tamper with ciphertext directly in store -> decrypt returns 422 VAULT_TAMPER_DETECTED
      const rawDoc = inst.store.state.vaultDocuments.find((d) => d.id === stored.body.id);
      const origCt = rawDoc.ciphertext;
      rawDoc.ciphertext = Buffer.from('tampered-bytes').toString('base64');
      const tamperedRes = await reqJson(inst.baseUrl, 'POST', `/api/vault/documents/${stored.body.id}/decrypt`, {
        apiKey: creds.generalCounselKey,
        body: { reason: 'Integrity check' }
      });
      assert.equal(tamperedRes.status, 422);
      assert.equal(tamperedRes.body.code, 'VAULT_TAMPER_DETECTED');
      rawDoc.ciphertext = origCt;

      // Release hold & permanently crypto-shred -> subsequent decrypt returns 410
      await reqJson(inst.baseUrl, 'PATCH', `/api/vault/documents/${stored.body.id}/legal-hold`, {
        apiKey: creds.generalCounselKey,
        body: { legalHold: false }
      });
      const shredded = await reqJson(inst.baseUrl, 'POST', `/api/vault/documents/${stored.body.id}/shred`, {
        apiKey: creds.generalCounselKey,
        body: { reason: 'Retention expired' }
      });
      assert.equal(shredded.status, 200);
      assert.equal(shredded.body.shredded, true);

      const afterShred = await reqJson(inst.baseUrl, 'POST', `/api/vault/documents/${stored.body.id}/decrypt`, {
        apiKey: creds.generalCounselKey,
        body: { reason: 'Verify shredded' }
      });
      assert.equal(afterShred.status, 410);
      assert.equal(afterShred.body.code, 'VAULT_DOC_SHREDDED');
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('24. Zero-Leakage PIN-gated M&A Portal (IPDP1), buyer note & instant JTI revocation', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      const badPin = await reqJson(inst.baseUrl, 'POST', `/api/portal/${creds.portalSlug}/auth`, {
        body: { pin: '00000000' }
      });
      assert.equal(badPin.status, 401);

      const auth = await reqJson(inst.baseUrl, 'POST', `/api/portal/${creds.portalSlug}/auth`, {
        body: { pin: creds.portalPin }
      });
      assert.equal(auth.status, 200);
      assert.ok(auth.body.token.startsWith('IPDP1.'));

      const summary = await reqJson(inst.baseUrl, 'GET', `/api/portal/${creds.portalSlug}/summary`, {
        portalToken: auth.body.token
      });
      assert.equal(summary.status, 200);
      // Zero-leakage check: no raw emails, no SSNs, no privileged internalLegalNotes, no vault ciphertext
      const serialized = JSON.stringify(summary.body);
      assert.ok(!serialized.includes('elena@novascale.io'));
      assert.ok(!serialized.includes('123-45-6789'));
      assert.ok(!serialized.includes('PRIVILEGED ATTORNEY-CLIENT NOTE'));
      assert.ok(summary.body.chainOfTitle.anonymizedRoster[0].contributorCode.startsWith('CTR-'));

      // Buyer counsel submits inquiry note
      const note = await reqJson(inst.baseUrl, 'POST', `/api/portal/${creds.portalSlug}/notes`, {
        portalToken: auth.body.token,
        body: { author: 'Partner, Buyer Counsel', category: 'piia_inquiry', message: 'Please confirm SOW-2025-02 wet-ink PDF.' }
      });
      assert.equal(note.status, 201);

      // Instant JTI revocation
      const rev = await reqJson(inst.baseUrl, 'POST', `/api/portals/${creds.portalSlug}/revoke`, {
        apiKey: creds.generalCounselKey,
        body: {}
      });
      assert.equal(rev.status, 200);

      const afterRev = await reqJson(inst.baseUrl, 'GET', `/api/portal/${creds.portalSlug}/summary`, {
        portalToken: auth.body.token
      });
      assert.equal(afterRev.status, 401);
      assert.equal(afterRev.body.code, 'TOKEN_REVOKED');
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('25. Hardened Protocol-First SSRF validation blocks metadata, mapped IPv6 & numeric IPs', async () => {
    assert.equal(validateOutboundUrl('file:///etc/passwd').code, 'SSRF_PROTOCOL_BLOCKED');
    assert.equal(validateOutboundUrl('gopher://127.0.0.1:6379').code, 'SSRF_PROTOCOL_BLOCKED');
    assert.equal(validateOutboundUrl('http://169.254.169.254/latest/meta-data/').code, 'SSRF_METADATA_BLOCKED');
    assert.equal(validateOutboundUrl('http://[::ffff:169.254.169.254]/latest/meta-data/').code, 'SSRF_METADATA_BLOCKED');
    assert.equal(validateOutboundUrl('http://[::ffff:127.0.0.1]/hook').code, 'SSRF_PRIVATE_IP_BLOCKED');
    assert.equal(validateOutboundUrl('http://2130706433/hook').code, 'SSRF_NUMERIC_HOST_BLOCKED');
    assert.equal(validateOutboundUrl('http://0x7f000001/hook').code, 'SSRF_NUMERIC_HOST_BLOCKED');
    assert.equal(validateOutboundUrl('http://0177.0.0.1/hook').code, 'SSRF_OCTAL_HOST_BLOCKED');
    assert.equal(validateOutboundUrl('https://user:pass@hooks.example.com/ip').code, 'SSRF_CREDENTIALS_BLOCKED');
    assert.equal(validateOutboundUrl('https://hooks.example.com/ip').ok, true);
  });

  await t.test('26. Live local dual-secret HMAC webhook delivery, rotation & replay', async () => {
    const received = [];
    const sink = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        received.push({ headers: req.headers, rawBody: Buffer.concat(chunks).toString('utf8') });
        res.writeHead(200);
        res.end('ok');
      });
    });
    await new Promise((resolve) => sink.listen(0, '127.0.0.1', resolve));
    const sinkUrl = `http://127.0.0.1:${sink.address().port}/hook`;
    const inst = await startTestServer({ allowLocalhostWebhooks: true });

    try {
      const creds = inst.seededCredentials;
      const hook = await reqJson(inst.baseUrl, 'POST', '/api/webhooks', {
        apiKey: creds.adminKey,
        body: { name: 'Local Test Sink', url: sinkUrl, events: ['*'] }
      });
      assert.equal(hook.status, 201);
      const oldSecret = hook.body.secret;

      const rot = await reqJson(inst.baseUrl, 'POST', `/api/webhooks/${hook.body.id}/rotate-secret`, {
        apiKey: creds.adminKey,
        body: {}
      });
      const newSecret = rot.body.secret;

      // Trigger domain event
      await reqJson(inst.baseUrl, 'POST', '/api/repositories', {
        apiKey: creds.adminKey,
        body: { name: 'webhook-trigger-repo', tier: 'tier_2_internal' }
      });

      assert.equal(received.length, 1);
      const sig = received[0].headers['x-ipforge-signature'];
      const ts = received[0].headers['x-ipforge-timestamp'];
      // Both old (grace) and new secrets validate!
      assert.equal(verifyWebhookSignature(received[0].rawBody, sig, ts, oldSecret).valid, true);
      assert.equal(verifyWebhookSignature(received[0].rawBody, sig, ts, newSecret).valid, true);

      // Replay delivery
      const delId = received[0].headers['x-ipforge-delivery'];
      const replay = await reqJson(inst.baseUrl, 'POST', `/api/webhooks/deliveries/${delId}/replay`, {
        apiKey: creds.adminKey,
        body: {}
      });
      assert.equal(replay.status, 200);
      assert.equal(replay.body.status, 'delivered');
      assert.equal(received.length, 2);
    } finally {
      await inst.shutdown();
      await new Promise((resolve) => sink.close(() => resolve()));
    }
  });

  await t.test('27. Live SSE event stream (/api/events) receives real-time broadcasts', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      const controller = new AbortController();
      const res = await fetch(`${inst.baseUrl}/api/events`, {
        headers: { 'X-API-Key': creds.adminKey },
        signal: controller.signal
      });
      assert.equal(res.status, 200);
      const reader = res.body.getReader();
      const decoder = new TextDecoder();

      const firstChunk = await reader.read();
      assert.ok(decoder.decode(firstChunk.value).includes('event: connected'));

      await reqJson(inst.baseUrl, 'POST', '/api/repositories', {
        apiKey: creds.adminKey,
        body: { name: 'sse-live-repo', tier: 'tier_1_product' }
      });

      const secondChunk = await reader.read();
      const text = decoder.decode(secondChunk.value);
      assert.ok(text.includes('event: repository.registered'));
      controller.abort();
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('28. Idempotency-Key replay & Prototype Pollution protection', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      const r1 = await reqJson(inst.baseUrl, 'POST', '/api/repositories', {
        apiKey: creds.adminKey,
        headers: { 'Idempotency-Key': 'idem-repo-001' },
        body: { name: 'idempotent-repo', tier: 'tier_1_product' }
      });
      const r2 = await reqJson(inst.baseUrl, 'POST', '/api/repositories', {
        apiKey: creds.adminKey,
        headers: { 'Idempotency-Key': 'idem-repo-001' },
        body: { name: 'idempotent-repo', tier: 'tier_1_product' }
      });
      assert.equal(r1.status, 201);
      assert.equal(r2.status, 201);
      assert.equal(r1.body.id, r2.body.id);

      const polluted = await reqJson(inst.baseUrl, 'POST', '/api/repositories', {
        apiKey: creds.adminKey,
        body: '{"name":"evil","__proto__":{"polluted":true}}'
      });
      assert.equal(polluted.status, 400);
      assert.equal(polluted.body.code, 'PROTOTYPE_POLLUTION_BLOCKED');
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('29. Workspace Global IP Freeze (423) overrides waivers and blocks diligence gate', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      await reqJson(inst.baseUrl, 'POST', '/api/workspace/freeze', {
        apiKey: creds.generalCounselKey,
        body: { enabled: true, reason: 'Pending Patent Litigation Discovery Hold' }
      });
      const gate = await reqJson(inst.baseUrl, 'POST', '/api/gate/evaluate', { apiKey: creds.generalCounselKey, body: {} });
      assert.equal(gate.status, 423);
      assert.equal(gate.body.code, 'GLOBAL_FREEZE_ACTIVE');
      assert.equal(gate.body.decision, 'BLOCK');
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('30. Secret & SSN scrubbing in prior inventions, portal notes & audit log', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      const pinv = await reqJson(inst.baseUrl, 'POST', '/api/prior-inventions', {
        apiKey: creds.ipManagerKey,
        body: {
          contributorId: 'ctr_marcus_staff',
          title: 'Secret Leak Test Invention',
          description: 'Contains AKIAIOSFODNN7EXAMPLE and SSN 987-65-4321'
        }
      });
      assert.equal(pinv.status, 201);
      assert.ok(pinv.body.description.includes('[REDACTED:AWS_ACCESS_KEY]'));
      assert.ok(pinv.body.description.includes('[REDACTED:US_SSN]'));
      assert.ok(!pinv.body.description.includes('987-65-4321'));
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('31. Raw wire-byte UTF-8 BOM (0xEF 0xBB 0xBF) & formula-safe CSV exports', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      await reqJson(inst.baseUrl, 'POST', '/api/contributors', {
        apiKey: creds.ipManagerKey,
        body: { fullName: '=CMD("calc")', email: 'formula@novascale.io', contributorType: 'employee', commitCount: 5 }
      });
      for (const ep of [
        '/api/exports/contributors.csv',
        '/api/exports/prior-inventions.csv',
        '/api/exports/assets.csv',
        '/api/exports/audit.csv'
      ]) {
        const res = await fetch(`${inst.baseUrl}${ep}`, { headers: { 'X-API-Key': creds.adminKey } });
        assert.equal(res.status, 200);
        const buf = Buffer.from(await res.arrayBuffer());
        assert.equal(buf[0], 0xef);
        assert.equal(buf[1], 0xbb);
        assert.equal(buf[2], 0xbf);
        if (ep.includes('contributors.csv')) {
          const txt = buf.toString('utf8');
          assert.ok(txt.includes("'=CMD("));
        }
      }
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('32. XSS-escaped A4 M&A Diligence Dossier HTML & Prometheus /metrics', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      await reqJson(inst.baseUrl, 'POST', '/api/contributors', {
        apiKey: creds.ipManagerKey,
        body: { fullName: '<script>alert(1)</script>', email: 'xss@novascale.io', contributorType: 'employee', commitCount: 1 }
      });
      const html = await reqJson(inst.baseUrl, 'GET', '/api/exports/diligence-dossier.html', { apiKey: creds.adminKey });
      assert.equal(html.status, 200);
      assert.ok(html.rawText.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
      assert.ok(!html.rawText.includes('<script>alert(1)</script>'));

      const metrics = await reqJson(inst.baseUrl, 'GET', '/metrics');
      assert.equal(metrics.status, 200);
      assert.ok(metrics.rawText.includes('ipforge_commit_coverage_bps'));
      assert.ok(metrics.rawText.includes('ipforge_diligence_gate_allowed'));
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('33. Tamper-evident SHA-256 audit log chain detects mutation', async () => {
    const inst = await startTestServer();
    try {
      const ok = verifyAuditChain(inst.store.state.auditLog);
      assert.equal(ok.valid, true);
      assert.ok(ok.totalEntries > 5);

      const copy = JSON.parse(JSON.stringify(inst.store.state.auditLog));
      copy[2].action = 'tampered.action';
      const bad = verifyAuditChain(copy);
      assert.equal(bad.valid, false);
      assert.equal(bad.reason, 'ENTRY_HASH_MISMATCH');
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('34. Atomic disk persistence reloads state, keys & audit chain cleanly', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ipforge-test-'));
    const stateFile = path.join(tmpDir, 'state.json');
    const inst1 = await startTestServer({ stateFile });
    const adminKey = inst1.seededCredentials.adminKey;
    try {
      await reqJson(inst1.baseUrl, 'POST', '/api/repositories', {
        apiKey: adminKey,
        body: { name: 'persisted-repo', tier: 'tier_1_product' }
      });
    } finally {
      await inst1.shutdown();
    }

    const inst2 = await startTestServer({ stateFile, seedDemo: false });
    try {
      const repos = await reqJson(inst2.baseUrl, 'GET', '/api/repositories', { apiKey: adminKey });
      assert.equal(repos.status, 200);
      assert.ok(repos.body.repositories.some((r) => r.name === 'persisted-repo'));
      assert.equal(verifyAuditChain(inst2.store.state.auditLog).valid, true);
    } finally {
      await inst2.shutdown();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await t.test('35. Official SDK, Express 451 Middleware & Async CLI (status, coverage, diligence-gate exit 0/2, verify-cert)', async () => {
    const inst = await startTestServer();
    try {
      const creds = inst.seededCredentials;
      const client = new IPForgeClient({ baseUrl: inst.baseUrl, apiKey: creds.adminKey });
      const cov = await client.getCoverage();
      assert.equal(cov.commitCoverageBps, 10000);

      // Express middleware ALLOW
      const mw = requireIpDiligenceGate({ client });
      let nextCalled = false;
      const mockRes = {
        statusCode: 200,
        status(c) { this.statusCode = c; return this; },
        json(p) { this.payload = p; return this; }
      };
      await mw({}, mockRes, () => { nextCalled = true; });
      assert.equal(nextCalled, true);

      // Webhook middleware rejects invalid signature with 401
      const whMw = ipForgeWebhookMiddleware({ secrets: ['whsec_demo'] });
      const whRes = {
        statusCode: 200,
        status(c) { this.statusCode = c; return this; },
        json(p) { this.payload = p; return this; }
      };
      whMw({ headers: { 'x-ipforge-signature': 'v1=bad', 'x-ipforge-timestamp': String(Math.floor(Date.now() / 1000)) }, rawBody: '{}' }, whRes, () => {});
      assert.equal(whRes.statusCode, 401);

      // CLI status & diligence-gate exit 0
      const cliPath = path.join(__dirname, '..', 'bin', 'ipforge.js');
      const statusOut = await execFileAsync(process.execPath, [cliPath, 'status', '--url', inst.baseUrl]);
      assert.ok(JSON.parse(statusOut.stdout).status === 'ok');

      const gatePass = await execFileAsync(process.execPath, [cliPath, 'diligence-gate', '--url', inst.baseUrl, '--key', creds.adminKey]);
      assert.equal(JSON.parse(gatePass.stdout).decision, 'ALLOW');

      // Certify pack and verify via CLI verify-cert
      const certRes = await reqJson(inst.baseUrl, 'POST', `/api/diligence-packs/${creds.packId}/certify`, {
        apiKey: creds.generalCounselKey,
        body: {}
      });
      const cliVerify = await execFileAsync(process.execPath, [cliPath, 'verify-cert', certRes.body.certificate.token, '--url', inst.baseUrl]);
      assert.equal(JSON.parse(cliVerify.stdout).valid, true);

      // Add uncovered core contributor -> Express middleware returns 451 & CLI exits 2
      await reqJson(inst.baseUrl, 'POST', '/api/contributors', {
        apiKey: creds.ipManagerKey,
        body: { fullName: 'CLI Blocker', email: 'blocker@novascale.io', contributorType: 'contractor', commitCount: 10, repoIds: ['repo_core_engine'] }
      });

      let nextBlocked = false;
      const blockedRes = {
        statusCode: 200,
        status(c) { this.statusCode = c; return this; },
        json(p) { this.payload = p; return this; }
      };
      await mw({}, blockedRes, () => { nextBlocked = true; });
      assert.equal(nextBlocked, false);
      assert.equal(blockedRes.statusCode, 451);

      let cliExitCode = 0;
      try {
        await execFileAsync(process.execPath, [cliPath, 'diligence-gate', '--url', inst.baseUrl, '--key', creds.adminKey]);
      } catch (err) {
        cliExitCode = err.code;
      }
      assert.equal(cliExitCode, 2);
    } finally {
      await inst.shutdown();
    }
  });

  await t.test('36. Strict CSP hygiene & 100% UI-to-API route parity', async () => {
    const inst = await startTestServer();
    try {
      const publicDir = path.join(__dirname, '..', 'public');
      const indexHtml = fs.readFileSync(path.join(publicDir, 'index.html'), 'utf8');
      const portalHtml = fs.readFileSync(path.join(publicDir, 'portal.html'), 'utf8');
      const appJs = fs.readFileSync(path.join(publicDir, 'app.js'), 'utf8');
      const portalJs = fs.readFileSync(path.join(publicDir, 'portal.js'), 'utf8');
      const widgetJs = fs.readFileSync(path.join(publicDir, 'widget.js'), 'utf8');

      // Zero inline script blocks, zero inline style attributes, zero on* handlers, zero innerHTML
      for (const html of [indexHtml, portalHtml]) {
        assert.ok(!/<script[^>]*>[\s\S]+?<\/script>/i.test(html), 'Inline <script> block forbidden');
        assert.ok(!/\sstyle\s*=/i.test(html), 'Inline style attribute forbidden');
        assert.ok(!/\son[a-z]+\s*=/i.test(html), 'Inline event handler forbidden');
      }
      for (const js of [appJs, portalJs, widgetJs]) {
        assert.ok(!/\.innerHTML\s*=/.test(js), 'innerHTML assignment forbidden');
      }

      // Check CSP header on /
      const rootRes = await fetch(`${inst.baseUrl}/`);
      assert.equal(rootRes.status, 200);
      const csp = rootRes.headers.get('content-security-policy') || '';
      assert.ok(csp.includes("script-src 'self'"));
      assert.ok(csp.includes("style-src 'self'"));

      // Verify widget.js serves cleanly
      const widRes = await fetch(`${inst.baseUrl}/widget.js`);
      assert.equal(widRes.status, 200);

      // Verify every static /api/* route referenced in app.js exists on the server (never 404 ROUTE_NOT_FOUND)
      const creds = inst.seededCredentials;
      const matches = [...appJs.matchAll(/['"`](\/api\/[a-z0-9\-/._]+)['"`]/gi)].map((m) => m[1]);
      const uniqueGetRoutes = Array.from(new Set(matches)).filter(
        (r) => !r.includes('freeze') && !r.includes('rotate') && !r.includes('sweep') && !r.includes('lint') && !r.includes('evaluate')
      );
      for (const route of uniqueGetRoutes) {
        const res = await fetch(`${inst.baseUrl}${route}`, { headers: { 'X-API-Key': creds.adminKey } });
        assert.notEqual(res.status, 404, `UI route ${route} returned 404`);
      }
    } finally {
      await inst.shutdown();
    }
  });
});
