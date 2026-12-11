import { escapeHtml, sanitizeCsvCell } from './security.js';
import { computeLicenseMrrCents, mergeEntitlements } from './policy-engine.js';
import { verifyAuditChain } from './audit-chain.js';

/**
 * Generates a portable `.lic` offline activation certificate file payload.
 */
export function buildOfflineLicFile(certificate, product) {
  return JSON.stringify(
    {
      format: 'LicenseVault Offline Certificate v1',
      algorithm: certificate.algorithm,
      kid: certificate.kid,
      product: {
        slug: product.slug,
        name: product.name,
        publicKeyFingerprint: product.signingKey.fingerprint
      },
      token: certificate.token,
      certificateHash: certificate.certificateHash,
      payload: certificate.payload,
      signature: certificate.signature,
      verificationNote:
        'Verify offline with Ed25519 public key using LicenseVault SDK verifyOfflineCertificate(lic.token, PUBLIC_KEY_PEM).'
    },
    null,
    2
  );
}

/**
 * Renders a printable A4 Commercial Software License Certificate HTML (XSS-safe).
 */
export function renderLicenseCertificateHtml({ license, product, policy, activeMachines = [], certificate = null }) {
  const entitlements = mergeEntitlements(policy?.entitlements, license?.entitlementOverrides);
  const entRows = Object.entries(entitlements)
    .map(
      ([k, v]) =>
        `<tr><td><code>${escapeHtml(k)}</code></td><td><strong>${escapeHtml(
          typeof v === 'boolean' ? (v ? 'Enabled' : 'Disabled') : String(v)
        )}</strong></td></tr>`
    )
    .join('');

  const machineRows =
    activeMachines.length > 0
      ? activeMachines
          .map(
            (m) =>
              `<tr><td>${escapeHtml(m.machineName || 'Unnamed Host')}</td><td><code>${escapeHtml(
                m.fingerprint
              )}</code></td><td>${escapeHtml(m.platform || '-')}</td><td>${escapeHtml(m.activatedAt)}</td></tr>`
          )
          .join('')
      : '<tr><td colspan="4" style="color:#64748b;text-align:center;">No machines activated yet — ready for deployment.</td></tr>';

  const certHash = certificate?.certificateHash || 'N/A';
  const statusColor = license.status === 'active' ? '#059669' : license.status === 'revoked' ? '#dc2626' : '#d97706';

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Software License Certificate — ${escapeHtml(product?.name || 'LicenseVault')}</title>
  <style>
    @page { size: A4; margin: 18mm; }
    * { box-sizing: border-box; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 28px; background: #f8fafc; }
    .sheet { max-width: 820px; margin: 0 auto; background: #fff; border: 1px solid #cbd5e1; border-radius: 12px; padding: 36px; box-shadow: 0 12px 32px rgba(15,23,42,0.08); }
    .header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #0f172a; padding-bottom: 18px; margin-bottom: 24px; }
    .brand { font-size: 12px; text-transform: uppercase; letter-spacing: 0.14em; color: #4f46e5; font-weight: 700; }
    h1 { margin: 6px 0 4px; font-size: 26px; }
    .subtitle { color: #475569; font-size: 13px; margin: 0; }
    .badge { display: inline-block; padding: 6px 14px; border-radius: 999px; font-weight: 700; font-size: 12px; text-transform: uppercase; color: #fff; background: ${statusColor}; }
    .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 22px; }
    .card { border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px 16px; background: #f8fafc; }
    .label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: #64748b; margin-bottom: 4px; }
    .value { font-size: 14px; font-weight: 600; color: #0f172a; word-break: break-word; }
    .key-box { font-family: "Consolas", "SFMono-Regular", monospace; font-size: 18px; font-weight: 700; letter-spacing: 0.08em; background: #0f172a; color: #e2e8f0; padding: 14px 18px; border-radius: 8px; text-align: center; margin-bottom: 22px; }
    h2 { font-size: 15px; margin: 22px 0 10px; color: #1e293b; border-left: 3px solid #4f46e5; padding-left: 10px; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; margin-bottom: 16px; }
    th, td { border: 1px solid #e2e8f0; padding: 8px 10px; text-align: left; }
    th { background: #f1f5f9; font-size: 11px; text-transform: uppercase; color: #475569; }
    code { font-family: "Consolas", monospace; font-size: 12px; background: #f1f5f9; padding: 2px 5px; border-radius: 4px; }
    .crypto { background: #eef2ff; border: 1px solid #c7d2fe; border-radius: 8px; padding: 14px; font-size: 12px; color: #312e81; }
    .crypto code { background: #fff; word-break: break-all; }
    .footer { margin-top: 26px; padding-top: 14px; border-top: 1px solid #e2e8f0; display: flex; justify-content: space-between; font-size: 11px; color: #64748b; }
    @media print { body { background: #fff; padding: 0; } .sheet { border: none; box-shadow: none; padding: 0; } }
  </style>
</head>
<body>
  <div class="sheet">
    <div class="header">
      <div>
        <div class="brand">LicenseVault Cryptographic Certificate</div>
        <h1>${escapeHtml(product?.name || 'Commercial Software')}</h1>
        <p class="subtitle">Official Commercial Software Entitlement &amp; Offline Activation Record</p>
      </div>
      <span class="badge">${escapeHtml(license.status)}</span>
    </div>

    <div class="key-box">${escapeHtml(license.maskedKey)}</div>

    <div class="grid">
      <div class="card">
        <div class="label">Licensed To</div>
        <div class="value">${escapeHtml(license.customerName)} (${escapeHtml(license.customerEmail)})</div>
      </div>
      <div class="card">
        <div class="label">License Plan &amp; Model</div>
        <div class="value">${escapeHtml(policy?.name || 'Custom')} — ${escapeHtml(policy?.model || 'NODE_LOCKED')}</div>
      </div>
      <div class="card">
        <div class="label">Issued / Expiration</div>
        <div class="value">${escapeHtml(license.createdAt)} → ${escapeHtml(license.expiresAt || 'Perpetual')}</div>
      </div>
      <div class="card">
        <div class="label">Seat Allocation</div>
        <div class="value">${activeMachines.length} / ${escapeHtml(String(license.maxMachines))} Active Machine Seats</div>
      </div>
    </div>

    <h2>Granted Feature Entitlements</h2>
    <table>
      <thead><tr><th>Entitlement Key</th><th>Allowance</th></tr></thead>
      <tbody>${entRows || '<tr><td colspan="2">Standard base entitlements</td></tr>'}</tbody>
    </table>

    <h2>Activated Machines</h2>
    <table>
      <thead><tr><th>Machine Name</th><th>Fingerprint</th><th>Platform</th><th>Activated At</th></tr></thead>
      <tbody>${machineRows}</tbody>
    </table>

    <div class="crypto">
      <strong>Ed25519 Cryptographic Proof:</strong><br/>
      Key ID: <code>${escapeHtml(product?.signingKey?.kid || 'N/A')}</code><br/>
      Public Key SHA-256: <code>${escapeHtml(product?.signingKey?.fingerprint || 'N/A')}</code><br/>
      Certificate Digest: <code>${escapeHtml(certHash)}</code>
    </div>

    <div class="footer">
      <span>License ID: ${escapeHtml(license.id)}</span>
      <span>Generated ${escapeHtml(new Date().toISOString())} by LicenseVault</span>
    </div>
  </div>
</body>
</html>`;
}

/**
 * Exports licenses, seat utilization, and MRR attribution as Formula-Safe UTF-8 BOM CSV.
 */
export function exportLicensesCsv(licenses, productsMap, policiesMap, machinesByLicense) {
  const headers = [
    'License ID',
    'Masked Key',
    'Product',
    'Policy',
    'Model',
    'Status',
    'Customer Name',
    'Customer Email',
    'Active Seats',
    'Max Seats',
    'Billing Interval',
    'Price USD',
    'Est MRR USD',
    'Created At',
    'Expires At',
    'Updates Until'
  ];

  const rows = [headers.map(sanitizeCsvCell).join(',')];
  for (const lic of licenses) {
    const product = productsMap.get(lic.productId);
    const policy = policiesMap.get(lic.policyId);
    const activeCount = (machinesByLicense.get(lic.id) || []).filter((m) => m.status === 'active').length;
    const priceUsd = ((lic.priceCents ?? policy?.priceCents ?? 0) / 100).toFixed(2);
    const mrrUsd = (computeLicenseMrrCents(lic, policy) / 100).toFixed(2);
    rows.push(
      [
        lic.id,
        lic.maskedKey,
        product?.name || lic.productId,
        policy?.name || lic.policyId,
        policy?.model || 'NODE_LOCKED',
        lic.status,
        lic.customerName,
        lic.customerEmail,
        activeCount,
        lic.maxMachines,
        lic.billingInterval || policy?.billingInterval || 'monthly',
        priceUsd,
        mrrUsd,
        lic.createdAt,
        lic.expiresAt || 'PERPETUAL',
        lic.updatesUntil || ''
      ]
        .map(sanitizeCsvCell)
        .join(',')
    );
  }
  return '\uFEFF' + rows.join('\r\n') + '\r\n';
}

/**
 * Renders Prometheus exposition format metrics.
 */
export function exportPrometheusMetrics(summary) {
  const lines = [
    '# HELP licensevault_licenses_total Total software licenses by lifecycle status',
    '# TYPE licensevault_licenses_total gauge',
    `licensevault_licenses_total{status="active"} ${summary.counts.active}`,
    `licensevault_licenses_total{status="suspended"} ${summary.counts.suspended}`,
    `licensevault_licenses_total{status="revoked"} ${summary.counts.revoked}`,
    `licensevault_licenses_total{status="expired"} ${summary.counts.expired}`,
    '# HELP licensevault_active_machines_total Currently activated machine seats',
    '# TYPE licensevault_active_machines_total gauge',
    `licensevault_active_machines_total ${summary.seats.activeMachines}`,
    '# HELP licensevault_seat_capacity_total Total licensed machine seat capacity across active licenses',
    '# TYPE licensevault_seat_capacity_total gauge',
    `licensevault_seat_capacity_total ${summary.seats.totalCapacity}`,
    '# HELP licensevault_seat_utilization_ratio Active machine seats divided by total capacity',
    '# TYPE licensevault_seat_utilization_ratio gauge',
    `licensevault_seat_utilization_ratio ${summary.seats.utilizationRatio.toFixed(4)}`,
    '# HELP licensevault_mrr_cents Estimated Monthly Recurring Revenue in cents',
    '# TYPE licensevault_mrr_cents gauge',
    `licensevault_mrr_cents ${summary.revenue.mrrCents}`,
    '# HELP licensevault_validations_total Cumulative runtime license validation checks',
    '# TYPE licensevault_validations_total counter',
    `licensevault_validations_total{result="valid"} ${summary.counters.validationsPassed}`,
    `licensevault_validations_total{result="invalid"} ${summary.counters.validationsFailed}`,
    '# HELP licensevault_floating_leases_reaped_total Cumulative stale floating seats auto-reaped',
    '# TYPE licensevault_floating_leases_reaped_total counter',
    `licensevault_floating_leases_reaped_total ${summary.counters.leasesReaped}`,
    '# HELP licensevault_audit_chain_valid Whether the SHA-256 tamper-evident audit chain is intact (1=valid, 0=tampered)',
    '# TYPE licensevault_audit_chain_valid gauge',
    `licensevault_audit_chain_valid ${summary.audit.valid ? 1 : 0}`
  ];
  return lines.join('\n') + '\n';
}

/**
 * Builds a Forensic Compliance & Cryptographic Verification Bundle (zero private keys!).
 */
export function exportForensicBundle(storeSnapshot) {
  const auditVerification = verifyAuditChain(storeSnapshot.auditChain);
  return {
    exportedAt: new Date().toISOString(),
    generator: 'LicenseVault Forensic Exporter v1.0',
    auditVerification,
    products: storeSnapshot.products.map((p) => ({
      id: p.id,
      slug: p.slug,
      name: p.name,
      keyPrefix: p.keyPrefix,
      activeKey: {
        kid: p.signingKey.kid,
        algorithm: p.signingKey.algorithm,
        fingerprint: p.signingKey.fingerprint,
        publicKeyPem: p.signingKey.publicKeyPem,
        createdAt: p.signingKey.createdAt
      },
      previousKeys: (p.previousKeys || []).map((k) => ({
        kid: k.kid,
        fingerprint: k.fingerprint,
        publicKeyPem: k.publicKeyPem,
        retiredAt: k.retiredAt
      }))
    })),
    licenseCount: storeSnapshot.licenses.length,
    activeMachineCount: storeSnapshot.machines.filter((m) => m.status === 'active').length,
    auditChain: storeSnapshot.auditChain
  };
}
