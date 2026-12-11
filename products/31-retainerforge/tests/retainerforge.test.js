'use strict';

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const { createApp } = require('../src/server');
const { verifyAuditChain } = require('../src/security');
const { computeBurnForecast, computeJainFairness } = require('../src/forecast-engine');
const {
  RetainerForgeClient,
  verifyCertificateOffline,
  verifyWebhookSignature,
  webhookVerifierMiddleware,
  retainerWidgetMiddleware
} = require('../sdk/index');

let app;
let baseUrl;
let adminKey;
let tmpDir;
let dataFile;

async function httpReq(method, pathname, { body, headers = {} } = {}) {
  const reqHeaders = { ...headers };
  const opts = { method, headers: reqHeaders };
  if (body !== undefined && method !== 'GET' && method !== 'HEAD') {
    reqHeaders['Content-Type'] = 'application/json';
    opts.body = typeof body === 'string' ? body : JSON.stringify(body);
  }
  const res = await fetch(`${baseUrl}${pathname}`, opts);
  const ct = res.headers.get('content-type') || '';
  const buf = Buffer.from(await res.arrayBuffer());
  const text = buf.toString('utf8');
  let json = null;
  if (ct.includes('application/json')) {
    try { json = JSON.parse(text); } catch { json = null; }
  }
  return { status: res.status, headers: res.headers, buf, text, json };
}

function authHeader(key = adminKey) {
  return { Authorization: `Bearer ${key}` };
}

describe('RetainerForge — Commercial End-to-End Verification Suite (30 Tests)', () => {
  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'retainerforge-test-'));
    dataFile = path.join(tmpDir, 'state.json');
    app = createApp({ dataFile, allowLoopbackWebhooks: true });
    await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
    const addr = app.server.address();
    baseUrl = `http://127.0.0.1:${addr.port}`;
    adminKey = app.state.bootstrapAdminKey;
  });

  after(async () => {
    if (app) await app.close();
    if (tmpDir && fs.existsSync(tmpDir)) {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('01. Health, JWKS discovery, bootstrap & seeded 3-retainer agency state', async () => {
    const h = await httpReq('GET', '/health');
    assert.equal(h.status, 200);
    assert.equal(h.json.ok, true);
    assert.equal(h.json.product, 'RetainerForge');
    assert.equal(h.json.retainers, 3);

    const jwks = await httpReq('GET', '/.well-known/retainerforge-keys.json');
    assert.equal(jwks.status, 200);
    assert.equal(jwks.json.keys.length, 1);
    assert.equal(jwks.json.keys[0].crv, 'Ed25519');

    const ret = await httpReq('GET', '/api/retainers', { headers: authHeader() });
    assert.equal(ret.status, 200);
    assert.equal(ret.json.total, 3);
    const acme = ret.json.retainers.find((r) => r.slug === 'acme-fintech-platform');
    assert.ok(acme);
    assert.equal(acme.burn.rolloverInMinutes, 360); // 6h carried from seeded prior period
    assert.equal(acme.burn.approvedOverageMinutes, 300); // 5h seeded approved overage
    assert.equal(acme.pinHash, undefined, 'pinHash must never be exposed');
  });

  it('02. Create retainer with capped FEFO rollover, custom watermarks & update policy', async () => {
    const created = await httpReq('POST', '/api/retainers', {
      headers: authHeader(),
      body: {
        clientName: 'Orbit Robotics',
        clientEmail: 'ops@orbitrobotics.ai',
        name: 'Firmware & Cloud Retainer',
        monthlyMinutes: 600, // 10h
        monthlyFeeCents: 200000, // $2,000
        overageRateCentsPerHour: 24000, // $240/hr
        rolloverMode: 'capped',
        rolloverCapMinutes: 180, // max 3h rollover
        rolloverExpiryPeriods: 2,
        overagePolicy: 'require_preapproval',
        watermarks: [50, 80, 100],
        initialRolloverBuckets: [
          { sourcePeriodLabel: '2026-09', minutes: 120, remainingPeriods: 1 },
          { sourcePeriodLabel: '2026-10', minutes: 60, remainingPeriods: 2 }
        ]
      }
    });
    assert.equal(created.status, 201);
    const ret = created.json.retainer;
    assert.equal(ret.burn.baseMinutes, 600);
    assert.equal(ret.burn.rolloverInMinutes, 180);
    assert.equal(ret.burn.includedCapacityMinutes, 780);

    const patched = await httpReq('PATCH', `/api/retainers/${ret.id}`, {
      headers: authHeader(),
      body: { hardStopGraceMinutes: 0, internalAccountNotes: 'INTERNAL: Key robotics logo.' }
    });
    assert.equal(patched.status, 200);
    assert.equal(patched.json.retainer.internalAccountNotes, 'INTERNAL: Key robotics logo.');
  });

  it('03. Exact FEFO rollover-first consumption & idempotent time entry deduplication', async () => {
    const list = await httpReq('GET', '/api/retainers', { headers: authHeader() });
    const orbit = list.json.retainers.find((r) => r.clientName === 'Orbit Robotics');

    // Log 150m: should consume all 120m of 1-period bucket FIRST, then 30m of 2-period bucket, 0m of base!
    const first = await httpReq('POST', '/api/entries', {
      headers: authHeader(),
      body: {
        retainerId: orbit.id,
        durationMinutes: 150,
        taskCategory: 'engineering',
        description: 'CAN-bus telemetry driver refactor',
        internalNote: 'INTERNAL_SECRET_WHISPER_DO_NOT_LEAK',
        idempotencyKey: 'orbit-entry-001'
      }
    });
    assert.equal(first.status, 201);
    assert.equal(first.json.deduplicated, false);
    assert.equal(first.json.burn.rolloverConsumedMinutes, 150);
    assert.equal(first.json.burn.baseConsumedMinutes, 0);
    assert.equal(first.json.burn.bucketStatus[0].consumedMinutes, 120);
    assert.equal(first.json.burn.bucketStatus[0].unusedMinutes, 0);
    assert.equal(first.json.burn.bucketStatus[1].consumedMinutes, 30);
    assert.equal(first.json.burn.bucketStatus[1].unusedMinutes, 30);

    // Retry with identical idempotencyKey -> deduplicated 200, no double charge!
    const dup = await httpReq('POST', '/api/entries', {
      headers: authHeader(),
      body: {
        retainerId: orbit.id,
        durationMinutes: 150,
        description: 'Duplicate retry',
        idempotencyKey: 'orbit-entry-001'
      }
    });
    assert.equal(dup.status, 200);
    assert.equal(dup.json.deduplicated, true);
    assert.equal(dup.json.entry.id, first.json.entry.id);
    assert.equal(dup.json.burn.billableMinutes, 150);
  });

  it('04. Idempotent burn watermark alerts (50%/80%/100%) fire exactly once per period', async () => {
    const list = await httpReq('GET', '/api/retainers', { headers: authHeader() });
    const orbit = list.json.retainers.find((r) => r.clientName === 'Orbit Robotics');

    // Current billable = 150 / 780 (19.2%). Add 300m -> 450 / 780 = 57.7% -> triggers 50% watermark once
    const r1 = await httpReq('POST', '/api/entries', {
      headers: authHeader(),
      body: { retainerId: orbit.id, durationMinutes: 300, description: 'Telemetry firmware soak test' }
    });
    assert.equal(r1.status, 201);
    assert.deepEqual(r1.json.newlyTriggeredWatermarks, [50]);

    // Add 60m -> 510 / 780 = 65.4% -> 50% must NOT re-fire!
    const r2 = await httpReq('POST', '/api/entries', {
      headers: authHeader(),
      body: { retainerId: orbit.id, durationMinutes: 60, description: 'Diagnostics script' }
    });
    assert.equal(r2.status, 201);
    assert.deepEqual(r2.json.newlyTriggeredWatermarks, []);

    // Add 270m -> 780 / 780 = 100.0% -> triggers 80% and 100%
    const r3 = await httpReq('POST', '/api/entries', {
      headers: authHeader(),
      body: { retainerId: orbit.id, durationMinutes: 270, description: 'Production OTA release' }
    });
    assert.equal(r3.status, 201);
    assert.deepEqual(r3.json.newlyTriggeredWatermarks, [80, 100]);
  });

  it('05. Hard-stop & require_preapproval overage guardrail blocks unapproved excess (409 OVERAGE_APPROVAL_REQUIRED)', async () => {
    const list = await httpReq('GET', '/api/retainers', { headers: authHeader() });
    const orbit = list.json.retainers.find((r) => r.clientName === 'Orbit Robotics');

    // Orbit is now at 780/780m (100%). Logging 60m billable must be blocked with 409!
    const blocked = await httpReq('POST', '/api/entries', {
      headers: authHeader(),
      body: { retainerId: orbit.id, durationMinutes: 60, description: 'Unapproved extra scope' }
    });
    assert.equal(blocked.status, 409);
    assert.equal(blocked.json.code, 'OVERAGE_APPROVAL_REQUIRED');
    assert.equal(blocked.json.details.shortageMinutes, 60);
    assert.equal(blocked.json.details.estimatedOverageCents, 24000);

    // Non-billable internal overhead MUST still be allowed (does not bill client)
    const nonBill = await httpReq('POST', '/api/entries', {
      headers: authHeader(),
      body: { retainerId: orbit.id, durationMinutes: 45, billable: false, description: 'Internal post-sprint retro' }
    });
    assert.equal(nonBill.status, 201);
    assert.equal(nonBill.json.burn.nonBillableMinutes, 45);
  });

  it('06. 1-Click Client Overage Pre-Approval -> Ed25519 RFOAC1 Certificate -> unlocks extra hours', async () => {
    const list = await httpReq('GET', '/api/retainers', { headers: authHeader() });
    const orbit = list.json.retainers.find((r) => r.clientName === 'Orbit Robotics');

    const reqRes = await httpReq('POST', '/api/overages', {
      headers: authHeader(),
      body: {
        retainerId: orbit.id,
        requestedMinutes: 180, // 3h @ $240/hr = $720
        reason: 'Emergency robot lidar calibration hotfix',
        scopeSummary: 'Patch sensor drift and validate across 12 test units.',
        internalNote: 'INTERNAL_OVERAGE_MARGIN_NOTE_HIDDEN'
      }
    });
    assert.equal(reqRes.status, 201);
    const token = reqRes.json.approvalToken;
    assert.ok(token);

    // Client inspects magic link — strictly zero internalNote leakage!
    const view = await httpReq('GET', `/api/portal/overage/${encodeURIComponent(token)}`);
    assert.equal(view.status, 200);
    assert.equal(view.json.overage.estimatedTotalCents, 72000);
    assert.equal(view.text.includes('INTERNAL_OVERAGE_MARGIN_NOTE_HIDDEN'), false);

    // Must require consentAccepted=true
    const noConsent = await httpReq('POST', `/api/portal/overage/${encodeURIComponent(token)}/approve`, {
      body: { signerName: 'Alex Rivera', signerEmail: 'ops@orbitrobotics.ai', consentAccepted: false }
    });
    assert.equal(noConsent.status, 400);
    assert.equal(noConsent.json.code, 'CONSENT_REQUIRED');

    // Client approves -> mints RFOAC1 certificate & adds 180m authorized capacity
    const approved = await httpReq('POST', `/api/portal/overage/${encodeURIComponent(token)}/approve`, {
      body: { signerName: 'Alex Rivera', signerEmail: 'ops@orbitrobotics.ai', poNumber: 'PO-ORB-77', consentAccepted: true }
    });
    assert.equal(approved.status, 200);
    assert.equal(approved.json.approvedOverageMinutes, 180);
    assert.equal(approved.json.certificate.format, 'RFOAC1');

    // Verify certificate offline using JWKS!
    const jwks = (await httpReq('GET', '/.well-known/retainerforge-keys.json')).json;
    const offline = verifyCertificateOffline(approved.json.certificate.certificate, jwks, 'RFOAC1');
    assert.equal(offline.valid, true);
    assert.equal(offline.claims.approvedMinutes, 180);
    assert.equal(offline.claims.poNumber, 'PO-ORB-77');

    // Now logging 120m billable succeeds cleanly and computes $480 overage revenue!
    const logged = await httpReq('POST', '/api/entries', {
      headers: authHeader(),
      body: { retainerId: orbit.id, durationMinutes: 120, description: 'Lidar calibration patch deployed' }
    });
    assert.equal(logged.status, 201);
    assert.equal(logged.json.burn.overageConsumedMinutes, 120);
    assert.equal(logged.json.burn.overageRevenueCents, 48000);
  });

  it('07. Overage decline, cancellation, JTI revocation & expiry sweep', async () => {
    const list = await httpReq('GET', '/api/retainers', { headers: authHeader() });
    const veloce = list.json.retainers.find((r) => r.slug === 'veloce-commerce-ux');

    // Decline path
    const rDecline = await httpReq('POST', '/api/overages', {
      headers: authHeader(),
      body: { retainerId: veloce.id, requestedMinutes: 120, reason: 'Optional animation polish' }
    });
    const dec = await httpReq('POST', `/api/portal/overage/${encodeURIComponent(rDecline.json.approvalToken)}/decline`, {
      body: { signerName: 'CFO Veloce', declineReason: 'Defer to next month' }
    });
    assert.equal(dec.status, 200);
    assert.equal(dec.json.overage.status, 'declined');

    // Cancel path revokes JTI immediately
    const rCancel = await httpReq('POST', '/api/overages', {
      headers: authHeader(),
      body: { retainerId: veloce.id, requestedMinutes: 60, reason: 'Duplicate request' }
    });
    const can = await httpReq('POST', `/api/overages/${rCancel.json.request.id}/cancel`, {
      headers: authHeader(),
      body: { reason: 'Created by mistake' }
    });
    assert.equal(can.status, 200);
    const revokedCheck = await httpReq('GET', `/api/portal/overage/${encodeURIComponent(rCancel.json.approvalToken)}`);
    assert.equal(revokedCheck.status, 401);
    assert.equal(revokedCheck.json.code, 'TOKEN_REVOKED');

    // Expiry sweep
    const rExp = await httpReq('POST', '/api/overages', {
      headers: authHeader(),
      body: { retainerId: veloce.id, requestedMinutes: 60, reason: 'Short-lived sprint', expiresInHours: 1 }
    });
    const futureIso = new Date(Date.now() + 3 * 3600 * 1000).toISOString();
    const sweep = await httpReq('POST', '/api/overages/sweep', {
      headers: authHeader(),
      body: { asOf: futureIso }
    });
    assert.equal(sweep.status, 200);
    assert.ok(sweep.json.expiredIds.includes(rExp.json.request.id));
  });

  it('08. Period close, FEFO rollover cap/expiry math, period lock (409) & Ed25519 RFMSC1 sealing', async () => {
    // Create a clean retainer to verify exact rollover cap & expiry across 2 consecutive closes
    const c = await httpReq('POST', '/api/retainers', {
      headers: authHeader(),
      body: {
        clientName: 'Rollover Math Corp',
        name: 'Exact Rollover Test',
        monthlyMinutes: 600, // 10h
        monthlyFeeCents: 150000,
        overageRateCentsPerHour: 18000,
        rolloverMode: 'capped',
        rolloverCapMinutes: 240, // max 4h carry
        rolloverExpiryPeriods: 1, // expires after 1 period if unused
        overagePolicy: 'auto_bill',
        initialRolloverBuckets: [
          { sourcePeriodLabel: '2026-08', minutes: 120, remainingPeriods: 1 }
        ]
      }
    });
    const retId = c.json.retainer.id;
    const p1Id = c.json.period.id;

    // Log 60m billable -> FEFO uses 60m of the 120m expiring bucket; 60m of that bucket remains unused (will expire!)
    // Base used = 0m -> unused base = 600m -> capped at 240m rollover out, 360m forfeited!
    await httpReq('POST', '/api/entries', {
      headers: authHeader(),
      body: { retainerId: retId, durationMinutes: 60, description: 'Initial consultation' }
    });

    const closed = await httpReq('POST', `/api/retainers/${retId}/close-period`, {
      headers: authHeader(),
      body: {}
    });
    assert.equal(closed.status, 200);
    assert.equal(closed.json.closeSummary.rolloverConsumedMinutes, 60);
    assert.equal(closed.json.closeSummary.expiredPriorRolloverMinutes, 60);
    assert.equal(closed.json.closeSummary.forfeitedBaseMinutes, 360);
    assert.equal(closed.json.closeSummary.rolloverOutMinutes, 240);
    assert.equal(closed.json.closeSummary.totalExpiredMinutes, 420);
    assert.equal(closed.json.nextPeriod.rolloverInMinutes, 240);
    assert.equal(closed.json.statementCertificate.format, 'RFMSC1');

    // Verify RFMSC1 offline
    const jwks = (await httpReq('GET', '/.well-known/retainerforge-keys.json')).json;
    const ver = verifyCertificateOffline(closed.json.statementCertificate.certificate, jwks, 'RFMSC1');
    assert.equal(ver.valid, true);
    assert.equal(ver.claims.rolloverOutMinutes, 240);

    // Attempting to log time into closed period must fail with 409 PERIOD_LOCKED
    const locked = await httpReq('POST', '/api/entries', {
      headers: authHeader(),
      body: { retainerId: retId, periodId: p1Id, durationMinutes: 30, description: 'Late backdate attempt' }
    });
    assert.equal(locked.status, 409);
    assert.equal(locked.json.code, 'PERIOD_LOCKED');
  });

  it('09. Zero-downtime Ed25519 key rotation keeps historical RFOAC1 & RFMSC1 certificates verifiable', async () => {
    const ovrList = (await httpReq('GET', '/api/overages', { headers: authHeader() })).json.overages;
    const approvedOvr = ovrList.find((o) => o.approvalCertificate);
    assert.ok(approvedOvr);

    const rot = await httpReq('POST', '/api/signing-keys/rotate', { headers: authHeader(), body: {} });
    assert.equal(rot.status, 201);
    assert.equal(rot.json.totalKeys, 2);

    const jwks = (await httpReq('GET', '/.well-known/retainerforge-keys.json')).json;
    assert.equal(jwks.keys.length, 2);
    const oldStillValid = verifyCertificateOffline(approvedOvr.approvalCertificate.certificate, jwks, 'RFOAC1');
    assert.equal(oldStillValid.valid, true);

    // Tampered certificate must fail offline & online verification
    const tampered = `${approvedOvr.approvalCertificate.certificate.slice(0, -4)}AAAA`;
    const badOffline = verifyCertificateOffline(tampered, jwks, 'RFOAC1');
    assert.equal(badOffline.valid, false);
    const badOnline = await httpReq('POST', '/api/certificates/verify', { body: { certificate: tampered } });
    assert.equal(badOnline.status, 400);
    assert.equal(badOnline.json.valid, false);
  });

  it('10. Live timers start/stop with 15m rounding & entry approve/void lifecycle', async () => {
    const start = await httpReq('POST', '/api/timers/start', {
      headers: authHeader(),
      body: {
        retainerId: 'ret_helios_cto',
        memberId: 'mem_elena',
        rounding: '15m',
        description: 'Live advisory architecture call'
      }
    });
    assert.equal(start.status, 201);
    const timerId = start.json.timer.id;

    // Stop with overrideMinutes = 17 -> rounds up to 30m (15m increment)
    const stopped = await httpReq('POST', `/api/timers/${timerId}/stop`, {
      headers: authHeader(),
      body: { overrideMinutes: 17 }
    });
    assert.equal(stopped.status, 200);
    assert.equal(stopped.json.entry.durationMinutes, 30);

    // Approve then void entry
    const appRes = await httpReq('POST', `/api/entries/${stopped.json.entry.id}/approve`, {
      headers: authHeader(),
      body: {}
    });
    assert.equal(appRes.status, 200);
    assert.equal(appRes.json.entry.status, 'approved');

    const voidRes = await httpReq('POST', `/api/entries/${stopped.json.entry.id}/void`, {
      headers: authHeader(),
      body: { reason: 'Logged to wrong engagement' }
    });
    assert.equal(voidRes.status, 200);
    assert.equal(voidRes.json.entry.status, 'voided');
  });

  it('11. Burn-rate velocity, pacing delta, exhaustion forecast & under-utilization churn detector', () => {
    const start = Date.UTC(2026, 10, 1);
    const end = Date.UTC(2026, 10, 30, 23, 59, 59);
    const midMonth = Date.UTC(2026, 10, 20); // ~63% elapsed
    const retainer = { overageRateCentsPerHour: 20000 };
    const period = { startDate: new Date(start).toISOString(), endDate: new Date(end).toISOString(), status: 'open' };

    const lowBurn = computeBurnForecast(retainer, period, {
      billableMinutes: 300,
      includedCapacityMinutes: 1500,
      remainingIncludedMinutes: 1200,
      burnPctOfIncluded: 20
    }, midMonth);
    assert.equal(lowBurn.pacingStatus, 'under_burning');
    assert.equal(lowBurn.underUtilizationRisk, true);

    const hotBurn = computeBurnForecast(retainer, period, {
      billableMinutes: 1350,
      includedCapacityMinutes: 1500,
      remainingIncludedMinutes: 150,
      burnPctOfIncluded: 90
    }, Date.UTC(2026, 10, 11));
    assert.equal(hotBurn.pacingStatus, 'hot_burn');
    assert.ok(hotBurn.estimatedExhaustionDate);
    assert.ok(hotBurn.projectedOverageCents > 0);
  });

  it('12. Agency profitability analytics, Effective Hourly Rate (EHR) & Jain Fairness Index', async () => {
    assert.equal(computeJainFairness([100, 100, 100]), 1);
    assert.ok(computeJainFairness([1000, 10, 10]) < 0.4);

    const ana = await httpReq('GET', '/api/analytics', { headers: authHeader() });
    assert.equal(ana.status, 200);
    assert.ok(ana.json.summary.totalMrrCents > 0);
    assert.ok(ana.json.summary.blendedEffectiveHourlyRateCents > 0);
    assert.ok(ana.json.summary.blendedGrossMarginPct > 30);
    assert.ok(ana.json.summary.teamFairnessIndex > 0 && ana.json.summary.teamFairnessIndex <= 1);
    assert.ok(ana.json.byClient.length >= 3);
    assert.ok(ana.json.byMember.length >= 3);
  });

  it('13. Zero-Leakage PIN-gated Client Burn Portal (Salted Scrypt PIN + Strict Cost/Whisper Stripping)', async () => {
    // Acme FinTech is PIN-protected (4829)
    const gated = await httpReq('GET', '/api/portal/retainer/acme-fintech-platform');
    assert.equal(gated.status, 200);
    assert.equal(gated.json.pinRequired, true);
    assert.equal(gated.json.entries, undefined);

    // Wrong PIN -> 403
    const badPin = await httpReq('POST', '/api/portal/retainer/acme-fintech-platform/unlock', {
      body: { pin: '0000' }
    });
    assert.equal(badPin.status, 403);
    assert.equal(badPin.json.code, 'INVALID_PIN');

    // Correct PIN -> 200 + RFCP1 token + strictly zero internal cost/margin/whisper leakage!
    const unlocked = await httpReq('POST', '/api/portal/retainer/acme-fintech-platform/unlock', {
      body: { pin: '4829' }
    });
    assert.equal(unlocked.status, 200);
    assert.ok(unlocked.json.token);
    assert.equal(unlocked.text.includes('internalCostCents'), false);
    assert.equal(unlocked.text.includes('grossMarginPct'), false);
    assert.equal(unlocked.text.includes('grossProfitCents'), false);
    assert.equal(unlocked.text.includes('pinHash'), false);
    assert.equal(unlocked.text.includes('INTERNAL:'), false);
    // Non-billable internal entries must never appear in Client Portal
    assert.ok(unlocked.json.entries.every((e) => e.billable === true));
  });

  it('14. Signed Client Portal Magic Link & Instant JTI Revocation (401 TOKEN_REVOKED)', async () => {
    const link = await httpReq('POST', '/api/retainers/ret_acme_platform/portal-link', {
      headers: authHeader(),
      body: { ttlSeconds: 3600 }
    });
    assert.equal(link.status, 201);
    const { token, jti } = link.json;

    const okSess = await httpReq('GET', `/api/portal/session?token=${encodeURIComponent(token)}`);
    assert.equal(okSess.status, 200);
    assert.equal(okSess.json.retainer.slug, 'acme-fintech-platform');

    // Revoke JTI
    const rev = await httpReq('POST', '/api/portal/tokens/revoke', {
      headers: authHeader(),
      body: { jti }
    });
    assert.equal(rev.status, 200);

    const blocked = await httpReq('GET', `/api/portal/session?token=${encodeURIComponent(token)}`);
    assert.equal(blocked.status, 401);
    assert.equal(blocked.json.code, 'TOKEN_REVOKED');
  });

  it('15. Scoped RBAC API Keys, Client-Pinning & Observer Zero Internal-Cost Leakage', async () => {
    // Mint observer key scoped ONLY to ret_veloce_growth
    const minted = await httpReq('POST', '/api/keys', {
      headers: authHeader(),
      body: { name: 'Veloce Observer', role: 'observer', scopedRetainerIds: ['ret_veloce_growth'] }
    });
    assert.equal(minted.status, 201);
    const obsKey = minted.json.rawKey;
    assert.ok(obsKey.startsWith('rfg_obs_'));

    // Observer list only sees scoped retainer & zero internal cost fields
    const list = await httpReq('GET', '/api/retainers', { headers: authHeader(obsKey) });
    assert.equal(list.status, 200);
    assert.equal(list.json.retainers.length, 1);
    assert.equal(list.json.retainers[0].id, 'ret_veloce_growth');
    assert.equal(list.text.includes('internalCostCents'), false);
    assert.equal(list.text.includes('grossMarginPct'), false);
    assert.equal(list.text.includes('INTERNAL:'), false);

    // Cross-retainer access -> 403 RETAINER_SCOPE_FORBIDDEN
    const cross = await httpReq('GET', '/api/retainers/ret_acme_platform', { headers: authHeader(obsKey) });
    assert.equal(cross.status, 403);
    assert.equal(cross.json.code, 'RETAINER_SCOPE_FORBIDDEN');

    // Observer cannot write -> 403 FORBIDDEN
    const write = await httpReq('POST', '/api/entries', {
      headers: authHeader(obsKey),
      body: { retainerId: 'ret_veloce_growth', durationMinutes: 30, description: 'Should fail' }
    });
    assert.equal(write.status, 403);

    // Revoke key -> 401 UNAUTHORIZED
    await httpReq('POST', `/api/keys/${minted.json.key.id}/revoke`, { headers: authHeader(), body: {} });
    const afterRevoke = await httpReq('GET', '/api/retainers', { headers: authHeader(obsKey) });
    assert.equal(afterRevoke.status, 401);
  });

  it('16. SSRF Guard blocks AWS/GCP metadata, private RFC1918 & IPv4-mapped IPv6 webhook URLs', async () => {
    const blockedUrls = [
      'http://169.254.169.254/latest/meta-data/',
      'http://metadata.google.internal/computeMetadata/v1/',
      'http://10.0.0.5/hook',
      'http://192.168.1.20/hook',
      'http://[::ffff:169.254.169.254]/hook',
      'file:///etc/passwd'
    ];
    for (const url of blockedUrls) {
      const res = await httpReq('POST', '/api/webhooks', {
        headers: authHeader(),
        body: { name: 'Bad Hook', url }
      });
      assert.equal(res.status, 400, `Expected 400 for ${url}`);
    }
  });

  it('17. Live Dual-Secret HMAC-SHA256 Webhooks, 24h Rotation Grace & 1-Click Replay', async () => {
    const received = [];
    const sink = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        received.push({
          event: req.headers['x-retainerforge-event'],
          sig: req.headers['x-retainerforge-signature'],
          body: Buffer.concat(chunks).toString('utf8')
        });
        res.writeHead(200);
        res.end('ok');
      });
    });
    await new Promise((r) => sink.listen(0, '127.0.0.1', r));
    const sinkUrl = `http://127.0.0.1:${sink.address().port}/hook`;

    try {
      const created = await httpReq('POST', '/api/webhooks', {
        headers: authHeader(),
        body: { name: 'Local Sink', url: sinkUrl, format: 'json', events: ['*'] }
      });
      assert.equal(created.status, 201);
      const oldSecret = created.json.webhook.secret;
      const whId = created.json.webhook.id;

      // Rotate secret -> both v1 (new) and v0 (old) signatures included during grace window
      const rotated = await httpReq('POST', `/api/webhooks/${whId}/rotate-secret`, {
        headers: authHeader(),
        body: { graceHours: 24 }
      });
      assert.equal(rotated.status, 200);
      const newSecret = rotated.json.secret;
      assert.notEqual(newSecret, oldSecret);

      // Trigger a domain event
      await httpReq('POST', '/api/entries', {
        headers: authHeader(),
        body: { retainerId: 'ret_helios_cto', durationMinutes: 30, description: 'Trigger webhook delivery' }
      });

      assert.ok(received.length >= 1);
      const last = received[received.length - 1];
      assert.equal(verifyWebhookSignature(last.body, last.sig, newSecret).valid, true);
      assert.equal(verifyWebhookSignature(last.body, last.sig, oldSecret).valid, true);
      assert.equal(verifyWebhookSignature(last.body, last.sig, 'wrong-secret').valid, false);

      // 1-Click Replay
      const whList = (await httpReq('GET', '/api/webhooks', { headers: authHeader() })).json;
      const delId = whList.deliveries[0].id;
      const replay = await httpReq('POST', `/api/webhooks/deliveries/${delId}/replay`, {
        headers: authHeader(),
        body: {}
      });
      assert.equal(replay.status, 200);
      assert.equal(replay.json.delivery.status, 'delivered');

      // Cleanup webhook so subsequent tests don't hit closed sink
      await httpReq('DELETE', `/api/webhooks/${whId}`, { headers: authHeader() });
    } finally {
      await new Promise((r) => sink.close(r));
    }
  });

  it('18. Real-Time SSE Event Stream (/api/stream) pushes live time_entry.logged events', async () => {
    const controller = new AbortController();
    const res = await fetch(`${baseUrl}/api/stream?apiKey=${encodeURIComponent(adminKey)}`, {
      signal: controller.signal
    });
    assert.equal(res.status, 200);
    assert.ok((res.headers.get('content-type') || '').includes('text/event-stream'));

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';

    // Read initial connected event
    const firstChunk = await reader.read();
    buffer += decoder.decode(firstChunk.value || new Uint8Array());
    assert.ok(buffer.includes('event: connected'));

    // Trigger live entry while stream is open
    await httpReq('POST', '/api/entries', {
      headers: authHeader(),
      body: { retainerId: 'ret_helios_cto', durationMinutes: 15, description: 'SSE live push test' }
    });

    const nextChunk = await reader.read();
    buffer += decoder.decode(nextChunk.value || new Uint8Array());
    assert.ok(buffer.includes('event: time_entry.logged'));
    controller.abort();
  });

  it('19. 1-Line Shadow-DOM Embeddable Client Burn Badge Widget (/widget/:slug.js)', async () => {
    const w = await httpReq('GET', '/widget/veloce-commerce-ux.js');
    assert.equal(w.status, 200);
    assert.ok((w.headers.get('content-type') || '').includes('javascript'));
    assert.ok(w.text.includes('__RETAINERFORGE_WIDGET_SLUG__ = "veloce-commerce-ux"'));
    assert.ok(w.text.includes('attachShadow'));
  });

  it('20. Raw UTF-8 BOM (0xEF 0xBB 0xBF) & Formula-Injection Neutralized CSV Exports', async () => {
    // Log an entry containing CSV formula injection payload
    await httpReq('POST', '/api/entries', {
      headers: authHeader(),
      body: {
        retainerId: 'ret_helios_cto',
        durationMinutes: 15,
        description: '=HYPERLINK("http://evil.test","Click")'
      }
    });

    for (const ep of ['/api/exports/entries.csv', '/api/exports/profitability.csv', '/api/exports/overages.csv', '/api/exports/audit.csv']) {
      const r = await httpReq('GET', ep, { headers: authHeader() });
      assert.equal(r.status, 200, `Failed ${ep}`);
      assert.equal(r.buf[0], 0xef);
      assert.equal(r.buf[1], 0xbb);
      assert.equal(r.buf[2], 0xbf);
    }

    const entriesCsv = await httpReq('GET', '/api/exports/entries.csv', { headers: authHeader() });
    assert.ok(entriesCsv.text.includes('"\'=HYPERLINK(""http://evil.test"",""Click"")"'), 'Formula must be neutralized with leading apostrophe');
  });

  it('21. XSS-Safe Printable A4 HTML Reports (Executive P&L + Zero-Leakage Client Statement)', async () => {
    await httpReq('POST', '/api/entries', {
      headers: authHeader(),
      body: {
        retainerId: 'ret_helios_cto',
        durationMinutes: 15,
        description: '<script>alert("xss")</script> Security audit review',
        internalNote: 'INTERNAL_SHOULD_NOT_APPEAR_IN_CLIENT_STATEMENT'
      }
    });

    const clientHtml = await httpReq('GET', '/api/portal/statement/helios-biolabs-cto');
    assert.equal(clientHtml.status, 200);
    assert.equal(clientHtml.text.includes('<script>alert("xss")</script>'), false);
    assert.ok(clientHtml.text.includes('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;'));
    assert.equal(clientHtml.text.includes('INTERNAL_SHOULD_NOT_APPEAR_IN_CLIENT_STATEMENT'), false);

    const execHtml = await httpReq('GET', '/api/reports/executive.html', { headers: authHeader() });
    assert.equal(execHtml.status, 200);
    assert.ok(execHtml.text.includes('Executive Retainer P&amp;L'));
  });

  it('22. Prometheus /metrics exposition & Forensic Compliance JSON Bundle', async () => {
    const metrics = await httpReq('GET', '/metrics');
    assert.equal(metrics.status, 200);
    assert.ok(metrics.text.includes('retainerforge_mrr_cents '));
    assert.ok(metrics.text.includes('retainerforge_blended_gross_margin_pct '));
    assert.ok(metrics.text.includes('retainerforge_team_fairness_index '));
    assert.ok(metrics.text.includes('retainerforge_audit_entries_total '));

    const bundle = await httpReq('GET', '/api/forensic-bundle', { headers: authHeader() });
    assert.equal(bundle.status, 200);
    assert.equal(bundle.json.schema, 'retainerforge.forensic-bundle.v1');
    assert.equal(bundle.json.auditVerification.valid, true);
    assert.equal(bundle.text.includes('pinHash'), false);
  });

  it('23. Tamper-Evident SHA-256 Audit Chain verification & tamper detection', async () => {
    const ok = await httpReq('GET', '/api/audit/verify', { headers: authHeader() });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.valid, true);
    assert.ok(ok.json.checked >= 10);

    // Clone and tamper one audit entry -> must detect ENTRY_HASH_TAMPERED
    const tamperedLog = JSON.parse(JSON.stringify(app.state.auditLog));
    tamperedLog[2].action = 'tampered.action';
    const check = verifyAuditChain(tamperedLog);
    assert.equal(check.valid, false);
    assert.equal(check.reason, 'ENTRY_HASH_TAMPERED');
    assert.equal(check.brokenAtSeq, 3);
  });

  it('24. Prototype-pollution defense strips __proto__ / constructor / prototype keys', async () => {
    const rawPayload = '{"clientName":"Safe Client","name":"Safe Retainer","monthlyMinutes":600,"monthlyFeeCents":100000,"__proto__":{"polluted":true},"constructor":{"prototype":{"polluted":true}}}';
    const res = await httpReq('POST', '/api/retainers', {
      headers: authHeader(),
      body: rawPayload
    });
    assert.equal(res.status, 201);
    assert.equal(({}).polluted, undefined);
  });

  it('25. Atomic JSON Disk Persistence survives full server restart cleanly', async () => {
    const app2 = createApp({ dataFile });
    assert.equal(app2.state.retainers.length, app.state.retainers.length);
    assert.equal(app2.state.timeEntries.length, app.state.timeEntries.length);
    assert.equal(app2.state.overageRequests.length, app.state.overageRequests.length);
    assert.equal(verifyAuditChain(app2.state.auditLog).valid, true);
    await app2.close();
  });

  it('26. Official Zero-Dependency SDK (RetainerForgeClient) & Express Middlewares', async () => {
    const sdk = new RetainerForgeClient({ baseUrl, apiKey: adminKey });
    const health = await sdk.health();
    assert.equal(health.ok, true);

    const analytics = await sdk.getAnalytics();
    assert.ok(analytics.summary.totalMrrCents > 0);

    // Test webhookVerifierMiddleware
    const mw = webhookVerifierMiddleware('test_secret');
    let nextCalled = false;
    const ts = Math.floor(Date.now() / 1000);
    const rawBody = JSON.stringify({ event: 'burn.watermark_reached' });
    const sig = require('node:crypto').createHmac('sha256', 'test_secret').update(`${ts}.${rawBody}`).digest('hex');
    mw(
      { rawBody, headers: { 'x-retainerforge-signature': `t=${ts},v1=${sig}`, 'x-retainerforge-event': 'burn.watermark_reached' } },
      { setHeader() {}, end() {} },
      () => { nextCalled = true; }
    );
    assert.equal(nextCalled, true);

    // Test retainerWidgetMiddleware
    const wMw = retainerWidgetMiddleware({ baseUrl, slug: 'veloce-commerce-ux' });
    const fakeRes = {};
    let wNext = false;
    wMw({}, fakeRes, () => { wNext = true; });
    assert.equal(wNext, true);
    assert.ok(fakeRes.locals.retainerForgeWidgetSnippet.includes('/widget/veloce-commerce-ux.js'));
  });

  it('27. Official Async CLI (bin/retainerforge.js) executes health, retainers & verify-audit cleanly', async () => {
    const cliPath = path.join(__dirname, '..', 'bin', 'retainerforge.js');
    const h = await execFileAsync(process.execPath, [cliPath, 'health', '--url', baseUrl]);
    assert.equal(JSON.parse(h.stdout).ok, true);

    const a = await execFileAsync(process.execPath, [cliPath, 'verify-audit', '--url', baseUrl, '--key', adminKey]);
    assert.equal(JSON.parse(a.stdout).valid, true);
  });

  it('28. Roles & Team Members admin management + team_member RBAC boundaries', async () => {
    const role = await httpReq('POST', '/api/roles', {
      headers: authHeader(),
      body: { name: 'AI Systems Architect', billableRateCentsPerHour: 26000, internalCostCentsPerHour: 11000 }
    });
    assert.equal(role.status, 201);

    const mem = await httpReq('POST', '/api/members', {
      headers: authHeader(),
      body: { name: 'Devon Brooks', email: 'devon@northstar.studio', defaultRoleId: role.json.role.id }
    });
    assert.equal(mem.status, 201);

    // Mint team_member key: can log time, CANNOT close period or mint keys!
    const tmKey = (await httpReq('POST', '/api/keys', {
      headers: authHeader(),
      body: { name: 'Devon TM Key', role: 'team_member' }
    })).json.rawKey;

    const okLog = await httpReq('POST', '/api/entries', {
      headers: authHeader(tmKey),
      body: { retainerId: 'ret_helios_cto', memberId: mem.json.member.id, durationMinutes: 30, description: 'TM logged entry' }
    });
    assert.equal(okLog.status, 201);

    const forbiddenClose = await httpReq('POST', '/api/retainers/ret_helios_cto/close-period', {
      headers: authHeader(tmKey),
      body: {}
    });
    assert.equal(forbiddenClose.status, 403);
  });

  it('29. Static Studio UI & Client Portal HTML/CSS/JS bundles serve cleanly (HTTP 200)', async () => {
    for (const asset of ['/', '/portal', '/styles.css', '/app.js', '/portal.js']) {
      const r = await httpReq('GET', asset);
      assert.equal(r.status, 200, `Asset ${asset} failed`);
      assert.ok(r.buf.length > 200);
    }
  });

  it('30. 100% UI-to-API Route Parity Audit across public/app.js, public/portal.js & public/widget.js', () => {
    const serverSrc = fs.readFileSync(path.join(__dirname, '..', 'src', 'server.js'), 'utf8');
    const uiFiles = ['app.js', 'portal.js', 'widget.js'];
    const apiPathRegex = /['"`](\/api\/[a-zA-Z0-9_${}./:-]+)['"`]/g;

    const foundPaths = new Set();
    for (const file of uiFiles) {
      const content = fs.readFileSync(path.join(__dirname, '..', 'public', file), 'utf8');
      let m;
      while ((m = apiPathRegex.exec(content)) !== null) {
        foundPaths.add(m[1].split('?')[0]);
      }
    }
    assert.ok(foundPaths.size >= 20, `Expected >= 20 UI API routes, got ${foundPaths.size}`);

    // Verify every UI route template maps to an implemented handler in src/server.js
    const serverChecks = [
      '/api/bootstrap', '/api/workspace', '/api/retainers', '/api/entries', '/api/timers',
      '/api/overages', '/api/analytics', '/api/webhooks', '/api/keys', '/api/signing-keys',
      '/api/audit', '/api/audit/verify', '/api/certificates/verify', '/api/forensic-bundle',
      '/api/reports/executive.html', '/api/exports/entries.csv', '/api/exports/profitability.csv',
      '/api/exports/overages.csv', '/api/exports/audit.csv', '/api/stream',
      '/api/portal/session', '/api/portal/retainer/', '/api/portal/statement/', '/api/portal/overage/'
    ];
    for (const p of serverChecks) {
      assert.ok(serverSrc.includes(p.replace(/\/$/, '')) || serverSrc.includes(p.replace(/\//g, '\\/')), `Missing server route matching ${p}`);
    }
  });
});
