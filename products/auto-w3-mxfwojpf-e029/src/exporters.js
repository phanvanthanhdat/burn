import crypto from 'node:crypto';
import { csvEscape } from './security.js';
import { compileCycloneDxCbom } from './pqc-engine.js';
import { computeComplianceSummary } from './compliance-engine.js';

/**
 * PQCForge Exporters:
 * 1. OWASP Formula-Neutralized CSV exports (CBOM, Controls, Vendors, Incidents, Audit).
 * 2. Printable A4 HTML Executive PQC Compliance Dossier with strict SHA-256 CSP style hash
 *    (ZERO unsafe-inline, full HTML escaping).
 */

export function escapeHtml(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const DOSSIER_CSS = `
:root { --ink: #0f172a; --muted: #475569; --accent: #0f766e; --border: #cbd5e1; --bg: #ffffff; --surface: #f8fafc; --danger: #b91c1c; --ok: #15803d; }
* { box-sizing: border-box; }
body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: var(--ink); background: var(--bg); margin: 0; padding: 28px; line-height: 1.5; font-size: 13px; }
.sheet { max-width: 960px; margin: 0 auto; border: 1px solid var(--border); padding: 32px; border-radius: 8px; }
header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid var(--accent); padding-bottom: 16px; margin-bottom: 20px; }
h1 { margin: 0 0 6px; font-size: 22px; color: var(--ink); }
h2 { font-size: 15px; margin: 22px 0 10px; padding-bottom: 4px; border-bottom: 1px solid var(--border); color: var(--accent); text-transform: uppercase; letter-spacing: 0.04em; }
.meta { color: var(--muted); font-size: 12px; }
.grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 14px 0; }
.kpi { background: var(--surface); border: 1px solid var(--border); border-radius: 6px; padding: 12px; }
.kpi-label { font-size: 11px; color: var(--muted); text-transform: uppercase; }
.kpi-value { font-size: 20px; font-weight: 700; margin-top: 4px; }
table { width: 100%; border-collapse: collapse; margin: 10px 0 18px; font-size: 12px; }
th, td { border: 1px solid var(--border); padding: 7px 9px; text-align: left; vertical-align: top; }
th { background: var(--surface); font-weight: 600; }
.badge { display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 11px; font-weight: 600; }
.ok { background: #dcfce7; color: var(--ok); }
.warn { background: #fef9c3; color: #854d0e; }
.fail { background: #fee2e2; color: var(--danger); }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; word-break: break-all; }
footer { margin-top: 24px; padding-top: 12px; border-top: 1px dashed var(--border); font-size: 11px; color: var(--muted); }
@media print { body { padding: 0; } .sheet { border: none; padding: 12px; } }
`.trim();

export const DOSSIER_STYLE_CSP_HASH = `sha256-${crypto.createHash('sha256').update(DOSSIER_CSS, 'utf8').digest('base64')}`;

export function renderExecutiveDossierHtml(profile, storeData) {
  const cbom = compileCycloneDxCbom(profile, profile.cryptoAssets || []);
  const compliance = computeComplianceSummary(profile);
  const latestMosca = profile.moscaAssessments[profile.moscaAssessments.length - 1] || null;
  const latestGate = profile.releaseGates[profile.releaseGates.length - 1] || null;
  const vaultCount = (storeData.vaultArtifacts || []).filter((v) => v.profileId === profile.id).length;

  const badgeClass = (status) => {
    if (status === 'PASS' || status === 'APPROVED' || status === 'true' || status === 'LOW') return 'ok';
    if (status === 'WARN' || status === 'WAIVED' || status === 'MEDIUM') return 'warn';
    return 'fail';
  };

  const assetRows = cbom.components
    .map((c) => {
      const pqLvl = c.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel;
      const safe = pqLvl > 0;
      const cnsa = c.properties.find((p) => p.name === 'pqcforge:cnsa20Approved')?.value === 'true';
      const loc = c.properties.find((p) => p.name === 'pqcforge:location')?.value || '';
      return `<tr>
        <td class="mono">${escapeHtml(c['bom-ref'])}</td>
        <td>${escapeHtml(c.name)}</td>
        <td class="mono">${escapeHtml(c.cryptoProperties.oid || 'N/A')}</td>
        <td>${escapeHtml(c.cryptoProperties.algorithmProperties.primitive)}</td>
        <td>Cat ${escapeHtml(pqLvl)}</td>
        <td><span class="badge ${safe ? 'ok' : 'fail'}">${safe ? 'QUANTUM_SAFE' : 'SHOR_VULNERABLE'}</span></td>
        <td>${cnsa ? 'YES' : 'NO'}</td>
        <td>${escapeHtml(loc)}</td>
      </tr>`;
    })
    .join('\n');

  const controlRows = profile.controls
    .map(
      (c) => `<tr>
      <td class="mono">${escapeHtml(c.id)}</td>
      <td>${escapeHtml(c.domain)}</td>
      <td>${escapeHtml(c.title)}</td>
      <td>${escapeHtml(c.framework)}</td>
      <td>${c.nonWaivable ? 'Invariant' : 'Waivable'}</td>
      <td><span class="badge ${badgeClass(c.status)}">${escapeHtml(c.status)}</span></td>
      <td class="mono">${escapeHtml(c.evidenceRef || '-')}</td>
    </tr>`
    )
    .join('\n');

  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PQCForge Executive Compliance Dossier — ${escapeHtml(profile.name)}</title>
<style>${DOSSIER_CSS}</style>
</head>
<body>
<div class="sheet">
  <header>
    <div>
      <h1>Post-Quantum Cryptography (PQC) Compliance Dossier</h1>
      <div class="meta">Organization: <strong>${escapeHtml(profile.name)}</strong> | Sector: ${escapeHtml(profile.sector)} | Region: ${escapeHtml(profile.region)}</div>
      <div class="meta">ISO 17442 LEI: <span class="mono">${escapeHtml(profile.lei || 'N/A')}</span> | Regulatory Tier: <strong>${escapeHtml(profile.classification?.tier || 'COMMERCIAL')}</strong></div>
    </div>
    <div class="meta">
      <div>Generated: ${escapeHtml(new Date().toISOString())}</div>
      <div>Frameworks: ${escapeHtml((profile.classification?.frameworks || []).join(', '))}</div>
    </div>
  </header>

  <div class="grid">
    <div class="kpi"><div class="kpi-label">CBOM PQC Readiness</div><div class="kpi-value">${escapeHtml(cbom.summary.pqcReadinessPercent)}%</div></div>
    <div class="kpi"><div class="kpi-label">18-Control Score</div><div class="kpi-value">${escapeHtml(compliance.scorePercent)}%</div></div>
    <div class="kpi"><div class="kpi-label">Mosca HNDL Risk</div><div class="kpi-value">${escapeHtml(latestMosca ? latestMosca.riskLevel : 'UNASSESSED')}</div></div>
    <div class="kpi"><div class="kpi-label">10-Year Vault Seals</div><div class="kpi-value">${escapeHtml(vaultCount)}</div></div>
  </div>

  <h2>1. Mosca Theorem (X + Y &gt; Z) &amp; Release Gate Posture</h2>
  <table>
    <thead><tr><th>Metric</th><th>Value</th></tr></thead>
    <tbody>
      <tr><td>Mosca Equation</td><td class="mono">${escapeHtml(latestMosca ? latestMosca.moscaEquation : 'Not evaluated')}</td></tr>
      <tr><td>Total Statutory &amp; HNDL Exposure (USD)</td><td class="mono">$${escapeHtml(latestMosca ? latestMosca.exposureUsd.totalExposureUsd : '0')}</td></tr>
      <tr><td>Latest 5-Hard-Block Release Gate</td><td><span class="badge ${badgeClass(latestGate ? latestGate.decision : 'WARN')}">${escapeHtml(latestGate ? latestGate.decision : 'NOT_EVALUATED')}</span></td></tr>
      <tr><td>Emergency PQC Release Freeze</td><td>${profile.releaseFreeze?.active ? 'ACTIVE — BLOCKED' : 'Inactive'}</td></tr>
    </tbody>
  </table>

  <h2>2. CycloneDX 1.6 Cryptographic Bill of Materials (CBOM)</h2>
  <table>
    <thead><tr><th>BOM Ref</th><th>Algorithm / Asset</th><th>ASN.1 OID</th><th>Primitive</th><th>NIST PQ Level</th><th>Status</th><th>CNSA 2.0</th><th>Location</th></tr></thead>
    <tbody>${assetRows || '<tr><td colspan="8">No cryptographic assets recorded.</td></tr>'}</tbody>
  </table>

  <h2>3. 18-Control PQC Compliance Matrix</h2>
  <table>
    <thead><tr><th>ID</th><th>Domain</th><th>Control Title</th><th>Framework</th><th>Policy</th><th>Status</th><th>Evidence Ref</th></tr></thead>
    <tbody>${controlRows}</tbody>
  </table>

  <footer>
    <div><strong>Cryptographic Verification:</strong> Verify PQCForge Ed25519 certificates offline via <code>/.well-known/jwks.json</code>.</div>
    <div class="mono">Scope Certificate (PQSC1): ${escapeHtml(profile.scopeCertificate || 'N/A')}</div>
  </footer>
</div>
</body>
</html>`;

  return { html, cspStyleHash: DOSSIER_STYLE_CSP_HASH };
}

export function exportProfileCsv(profile, section = 'cbom') {
  const rows = [];
  if (section === 'controls') {
    rows.push(['ControlID', 'Domain', 'Framework', 'Title', 'NonWaivable', 'Weight', 'Status', 'Owner', 'EvidenceRef', 'Notes', 'UpdatedAt']);
    for (const c of profile.controls || []) {
      rows.push([
        c.id,
        c.domain,
        c.framework,
        c.title,
        c.nonWaivable,
        c.weight,
        c.status,
        c.owner,
        c.evidenceRef || '',
        c.notes || '',
        c.updatedAt,
      ]);
    }
  } else if (section === 'vendors') {
    rows.push(['VendorID', 'VendorName', 'Category', 'ReadinessScore', 'Tier', 'FIPS140Module', 'ContractualPqcSla', 'AssessedAt']);
    for (const v of profile.vendors || []) {
      rows.push([
        v.id,
        v.vendorName,
        v.category,
        v.readinessScore,
        v.tier,
        v.fips140ModuleId || '',
        v.contractualPqcSlaDate || '',
        v.assessedAt,
      ]);
    }
  } else if (section === 'incidents') {
    rows.push(['IncidentID', 'Type', 'Severity', 'OccurredAt', 'EmergencyRevocation1h', 'EarlyWarning24h', 'CSIRT72h', 'TotalExposureUSD']);
    for (const inc of profile.incidents || []) {
      rows.push([
        inc.id,
        inc.incidentType,
        inc.severity,
        inc.occurredAt,
        inc.deadlines?.emergencyRevocation1h || '',
        inc.deadlines?.nis2DoraEarlyWarning24h || '',
        inc.deadlines?.csirtFullReport72h || '',
        inc.exposureUsd?.totalExposureUsd || '0',
      ]);
    }
  } else {
    // Default: CBOM CSV
    rows.push(['AssetID', 'CbomRef', 'Name', 'AssetType', 'OID', 'Primitive', 'ClassicalBits', 'NistPqLevel', 'QuantumSafe', 'Cnsa20Approved', 'FipsModule', 'Location']);
    for (const a of profile.cryptoAssets || []) {
      rows.push([
        a.id || '',
        a.cbomRef || '',
        a.name || '',
        a.assetType || 'algorithm',
        a.oid || '',
        a.primitive || '',
        a.classicalBits ?? '',
        a.pqLevel ?? '',
        Boolean(a.quantumSafe),
        Boolean(a.cnsa20Approved),
        a.fipsModuleId || '',
        a.location || '',
      ]);
    }
  }

  return `${rows.map((r) => r.map((cell) => csvEscape(cell)).join(',')).join('\r\n')}\r\n`;
}
