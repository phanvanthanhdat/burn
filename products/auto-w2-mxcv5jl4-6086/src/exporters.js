import { neutralizeCsvCell, escapeHtml, computeStyleCspHash } from './security.js';
import { evaluateAuditRegressionGate } from './compliance-engine.js';

/* ============================================================================
 * DroneSecForge Exporters
 * - OWASP Formula-Neutralized Raw UTF-8 BOM CSV Exporter
 * - Printable A4 HTML Compliance Dossier with Dynamic SHA-256 CSP Style Hash
 * ============================================================================ */

const UTF8_BOM = '\uFEFF';

function toCsv(headers, rows) {
  const lines = [headers.map(neutralizeCsvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(neutralizeCsvCell).join(','));
  }
  return `${UTF8_BOM}${lines.join('\r\n')}\r\n`;
}

export function exportDatasetCsv(state, dataset) {
  const key = String(dataset || '').toLowerCase();
  switch (key) {
    case 'fleets':
      return toCsv(
        ['id', 'name', 'operator_name', 'jurisdictions', 'faa_registration', 'easa_operator_id', 'cta2063_serial', 'ops_mode', 'mtow_kg', 'sail_level', 'easa_category', 'ndaa_mandatory'],
        (state.fleets || []).map((f) => [
          f.id,
          f.name,
          f.operator_name,
          (f.jurisdictions || []).join('|'),
          f.faa_registration || '',
          f.easa_operator_id || '',
          f.cta2063_serial || '',
          f.ops_mode,
          f.mtow_kg,
          f.scope?.sailLevel || '',
          f.scope?.easaCategory || '',
          String(Boolean(f.scope?.ndaaAsdaMandatory)),
        ]),
      );
    case 'gates':
      return toCsv(
        ['id', 'fleetId', 'verdict', 'passed', 'hardBlockCount', 'blocks', 'evaluatedAt'],
        (state.gateEvaluations || []).map((g) => [
          g.id,
          g.fleetId,
          g.verdict,
          String(g.passed),
          g.hardBlockCount,
          (g.blocks || []).map((b) => `${b.code}:${b.message}`).join(' ; '),
          g.evaluatedAt,
        ]),
      );
    case 'firmware':
      return toCsv(
        ['id', 'fleetId', 'version', 'target_subsystem', 'signature_alg', 'sha256_digest', 'sbom_format', 'hitl_fts_latency_ms', 'canary_pct', 'verdict'],
        (state.firmwareReleases || []).map((fw) => [
          fw.id,
          fw.fleetId,
          fw.version,
          fw.target_subsystem,
          fw.signature_alg,
          fw.sha256_digest,
          fw.sbom_format,
          fw.hitl_fts_latency_ms,
          fw.canary_pct,
          fw.evaluation?.verdict || fw.status,
        ]),
      );
    case 'incidents':
      return toCsv(
        ['id', 'fleetId', 'title', 'category', 'severity', 'status', 'detectedAt', 'atc_15m', 'cisa_nis2_24h', 'easa_72h', 'faa_10d', 'exposureUsd'],
        (state.incidents || []).map((inc) => [
          inc.id,
          inc.fleetId,
          inc.title,
          inc.category,
          inc.severity,
          inc.status,
          inc.detectedAt,
          inc.clocks?.atc_ussp_emergency_15m || '',
          inc.clocks?.cisa_nis2_early_warning_24h || '',
          inc.clocks?.easa_376_csirt_72h || '',
          inc.clocks?.faa_part_107_9_accident_10d || '',
          inc.exposureUsdFormatted || '',
        ]),
      );
    case 'controls':
      return toCsv(
        ['id', 'domain', 'title', 'framework', 'nonWaivable', 'severity', 'status', 'owner', 'evidenceRef'],
        (state.controls || []).map((c) => [
          c.id,
          c.domain,
          c.title,
          c.framework,
          String(c.nonWaivable),
          c.severity,
          c.status,
          c.owner,
          c.evidenceRef || '',
        ]),
      );
    case 'vendors':
      return toCsv(
        ['id', 'name', 'category', 'origin_country', 'blue_uas_cleared', 'fcc_covered_list', 'foreign_telemetry_phone_home', 'status'],
        (state.vendors || []).map((v) => [
          v.id,
          v.name,
          v.category,
          v.origin_country,
          String(Boolean(v.blue_uas_cleared)),
          String(Boolean(v.fcc_covered_list)),
          String(Boolean(v.foreign_telemetry_phone_home)),
          v.status,
        ]),
      );
    case 'missions':
      return toCsv(
        ['id', 'fleetId', 'name', 'verdict', 'passed', 'hardBlockCount', 'routeDistanceKm', 'maxPlannedAltM', 'laanc_auth_code', 'evaluatedAt'],
        (state.missions || []).map((m) => [
          m.id,
          m.fleetId,
          m.name,
          m.verdict,
          String(Boolean(m.passed)),
          m.hardBlockCount,
          m.metrics?.totalRouteDistanceKm ?? '',
          m.metrics?.maxPlannedAltM ?? '',
          m.laanc_auth_code || m.ussp_corridor_id || '',
          m.evaluatedAt,
        ]),
      );
    case 'telemetry':
      return toCsv(
        ['id', 'fleetId', 'aircraftSerial', 'status', 'recommendedAction', 'framesAnalyzed', 'anomalyCount', 'criticalCount', 'maxImpliedSpeedMmPerSec', 'analyzedAt'],
        (state.telemetryAnalyses || []).map((t) => [
          t.id,
          t.fleetId,
          t.aircraftSerial || '',
          t.status,
          t.recommendedAction,
          t.summary?.framesAnalyzed ?? 0,
          t.summary?.anomalyCount ?? 0,
          t.summary?.criticalCount ?? 0,
          t.summary?.maxImpliedSpeedMmPerSec ?? '0',
          t.analyzedAt,
        ]),
      );
    case 'certificates':
      return toCsv(
        ['prefix', 'kid', 'jti', 'issuedAt', 'revoked'],
        (state.certificates || []).map((c) => {
          const isRevoked =
            (state.revokedCertJtis || []).includes(c.jti) ||
            (state.revokedPortalJtis || []).includes(c.jti);
          return [c.prefix, c.kid, c.jti, c.issuedAt, String(isRevoked)];
        }),
      );
    case 'audit':
      return toCsv(
        ['seq', 'id', 'ts', 'action', 'actor', 'prevHash', 'entryHash'],
        (state.auditLog || []).map((a) => [a.seq, a.id, a.ts, a.action, a.actor, a.prevHash, a.entryHash]),
      );
    default: {
      const err = new Error(`Unsupported CSV dataset: ${dataset}`);
      err.statusCode = 400;
      err.code = 'UNSUPPORTED_CSV_DATASET';
      throw err;
    }
  }
}

export function renderA4DossierHtml(state, fleetId = null) {
  const readiness = evaluateAuditRegressionGate(state, fleetId);
  const fleets = fleetId ? state.fleets.filter((f) => f.id === fleetId) : state.fleets;
  const generatedAt = new Date().toISOString();

  const css = `
    @page { size: A4; margin: 14mm; }
    * { box-sizing: border-box; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; background: #ffffff; margin: 0; padding: 24px; line-height: 1.45; }
    .sheet { max-width: 900px; margin: 0 auto; }
    header { border-bottom: 3px solid #0284c7; padding-bottom: 14px; margin-bottom: 18px; display: flex; justify-content: space-between; align-items: flex-end; }
    h1 { margin: 0; font-size: 22px; color: #0c4a6e; }
    .sub { font-size: 12px; color: #475569; margin-top: 4px; }
    .badge { display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 11px; font-weight: 700; }
    .ok { background: #dcfce7; color: #166534; }
    .bad { background: #fee2e2; color: #991b1b; }
    .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 18px; }
    .card { border: 1px solid #cbd5e1; border-radius: 8px; padding: 10px 12px; background: #f8fafc; }
    .card .k { font-size: 11px; color: #64748b; text-transform: uppercase; }
    .card .v { font-size: 18px; font-weight: 700; color: #0f172a; margin-top: 2px; }
    h2 { font-size: 15px; color: #0c4a6e; border-bottom: 1px solid #e2e8f0; padding-bottom: 4px; margin: 18px 0 8px; }
    table { width: 100%; border-collapse: collapse; font-size: 11.5px; margin-bottom: 14px; }
    th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
    th { background: #f1f5f9; font-weight: 600; }
    code { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 11px; }
    footer { margin-top: 24px; border-top: 1px solid #cbd5e1; padding-top: 10px; font-size: 11px; color: #64748b; display: flex; justify-content: space-between; }
  `;
  const styleHash = computeStyleCspHash(css);

  const fleetRows = fleets.map((f) => `
    <tr>
      <td><code>${escapeHtml(f.id)}</code></td>
      <td>${escapeHtml(f.name)}</td>
      <td><code>${escapeHtml(f.faa_registration || f.easa_operator_id || 'N/A')}</code></td>
      <td><code>${escapeHtml(f.cta2063_serial)}</code></td>
      <td>${escapeHtml(f.scope?.sailLevel || '')} (${escapeHtml(f.scope?.easaCategory || '')})</td>
      <td>${escapeHtml((f.scope?.applicableRegimes || []).join(', '))}</td>
    </tr>
  `).join('');

  const controlRows = (state.controls || []).map((c) => `
    <tr>
      <td><code>${escapeHtml(c.id)}</code></td>
      <td>${escapeHtml(c.title)}</td>
      <td>${escapeHtml(c.framework)}</td>
      <td>${c.nonWaivable ? 'NON-WAIVABLE' : 'WAIVABLE'}</td>
      <td><span class="badge ${c.status === 'PASS' ? 'ok' : 'bad'}">${escapeHtml(c.status)}</span></td>
    </tr>
  `).join('');

  const missionRows = (state.missions || [])
    .filter((m) => !fleetId || m.fleetId === fleetId)
    .map((m) => `
    <tr>
      <td><code>${escapeHtml(m.id)}</code></td>
      <td>${escapeHtml(m.name)}</td>
      <td>${escapeHtml(m.metrics?.totalRouteDistanceKm ?? '')} km</td>
      <td>${escapeHtml(m.metrics?.maxPlannedAltM ?? '')} m AGL</td>
      <td><span class="badge ${m.passed ? 'ok' : 'bad'}">${escapeHtml(m.verdict)}</span></td>
    </tr>
  `).join('');

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>DroneSecForge — UAS Cyber & Regulatory Compliance Dossier</title>
  <style>${css}</style>
</head>
<body>
  <div class="sheet">
    <header>
      <div>
        <h1>DroneSecForge — Regulatory &amp; OT Cybersecurity Dossier</h1>
        <div class="sub">FAA Part 89/107/108/135 &bull; NDAA &sect;848 / ASDA &bull; EASA SORA 2.5 / U-Space EU 2021/664 &bull; RTCA DO-326A</div>
      </div>
      <div>
        <span class="badge ${readiness.readyForCertification ? 'ok' : 'bad'}">${readiness.readyForCertification ? 'CERTIFICATION READY' : 'ACTION REQUIRED'}</span>
      </div>
    </header>

    <section class="grid">
      <div class="card"><div class="k">Compliance Score</div><div class="v">${readiness.complianceScorePct}%</div></div>
      <div class="card"><div class="k">Fleets Covered</div><div class="v">${fleets.length}</div></div>
      <div class="card"><div class="k">Ed25519 Certs</div><div class="v">${(state.certificates || []).length}</div></div>
      <div class="card"><div class="k">Vault Records</div><div class="v">${(state.vaultRecords || []).length}</div></div>
    </section>

    <h2>1. Registered UAS Fleets &amp; JARUS SORA 2.5 Classification</h2>
    <table>
      <thead><tr><th>Fleet ID</th><th>Name</th><th>FAA / EASA ID</th><th>CTA-2063-A Serial</th><th>SORA SAIL</th><th>Applicable Regimes</th></tr></thead>
      <tbody>${fleetRows}</tbody>
    </table>

    <h2>2. Authorized BVLOS Mission Corridors &amp; NFZ Geofence Checks</h2>
    <table>
      <thead><tr><th>Mission ID</th><th>Corridor Name</th><th>Distance</th><th>Max Alt</th><th>Verdict</th></tr></thead>
      <tbody>${missionRows || '<tr><td colspan="5">No missions evaluated</td></tr>'}</tbody>
    </table>

    <h2>3. 18-Control UAS Cybersecurity &amp; Safety Invariant Matrix</h2>
    <table>
      <thead><tr><th>ID</th><th>Control</th><th>Framework</th><th>Policy</th><th>Status</th></tr></thead>
      <tbody>${controlRows}</tbody>
    </table>

    <footer>
      <div>Generated by DroneSecForge v1.1.0 &bull; ${escapeHtml(generatedAt)}</div>
      <div>Audit Chain Entries: ${(state.auditLog || []).length} &bull; Revoked Certs: ${(state.revokedCertJtis || []).length + (state.revokedPortalJtis || []).length} &bull; Freeze Active: ${state.governance?.globalFreezeActive ? 'YES (451)' : 'NO'}</div>
    </footer>
  </div>
</body>
</html>`;

  return { html, styleHash };
}
