// ScopeGuard — Printable Change Order Addendum HTML & Excel-Ready UTF-8 BOM CSV Exporters

import { formatMoney, addBusinessDays, roundMoney } from './scope-engine.js';

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function escapeCsvCell(value) {
  let str = String(value ?? '');
  // Neutralize Excel formula injection
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function renderChangeOrderDocumentHtml({ agency, project, changeOrder, projectHealth }) {
  const cur = changeOrder.financials.currency || project.currency || 'USD';
  const isApproved = changeOrder.status === 'APPROVED';

  const priorValue = isApproved
    ? roundMoney(projectHealth.revisedContractValue - changeOrder.financials.grandTotal, cur)
    : projectHealth.revisedContractValue;
  const afterValue = isApproved
    ? projectHealth.revisedContractValue
    : roundMoney(projectHealth.revisedContractValue + changeOrder.financials.grandTotal, cur);

  const priorDays = Math.max(
    0,
    projectHealth.approvedImpactDays - (isApproved ? changeOrder.scheduleImpactDays : 0)
  );
  const beforeEnd = addBusinessDays(project.baselineEndDate, priorDays) || project.baselineEndDate;
  const afterEnd =
    addBusinessDays(project.baselineEndDate, priorDays + changeOrder.scheduleImpactDays) ||
    project.baselineEndDate;

  const itemRows = changeOrder.financials.items
    .map(
      (item, idx) => `
      <tr>
        <td>${idx + 1}</td>
        <td>
          <strong>${escapeHtml(item.title)}</strong>
          ${item.description ? `<div class="muted">${escapeHtml(item.description)}</div>` : ''}
        </td>
        <td class="cap">${escapeHtml(item.billingType)}</td>
        <td class="num">${escapeHtml(item.quantity)}</td>
        <td class="num">${escapeHtml(formatMoney(item.unitRate, cur))}</td>
        <td class="num"><strong>${escapeHtml(formatMoney(item.lineTotal, cur))}</strong></td>
      </tr>`
    )
    .join('');

  const cert = changeOrder.approvalCertificate;
  const certificateSection = cert
    ? `
      <section class="cert-box">
        <div class="cert-header">
          <span class="badge approved">DIGITALLY APPROVED &amp; VERIFIED</span>
          <span class="mono">Certificate ID: ${escapeHtml(cert.certificateId)}</span>
        </div>
        <div class="grid-2">
          <div>
            <p><strong>Signed By:</strong> ${escapeHtml(cert.signerName)}${cert.signerTitle ? ` (${escapeHtml(cert.signerTitle)})` : ''}</p>
            <p><strong>Signer Email:</strong> ${escapeHtml(cert.signerEmail)}</p>
            <p><strong>Approved At (UTC):</strong> ${escapeHtml(cert.signedAt)}</p>
          </div>
          <div>
            <p><strong>PO Reference:</strong> ${escapeHtml(cert.poNumber || 'N/A')}</p>
            <p><strong>Client IP:</strong> ${escapeHtml(cert.ipAddress)}</p>
            <p><strong>Client Note:</strong> ${escapeHtml(cert.comment || '—')}</p>
          </div>
        </div>
        <div class="hashes">
          <div><span>Document Snapshot SHA-256:</span> <code>${escapeHtml(cert.documentSnapshotHash)}</code></div>
          <div><span>Approval Certificate SHA-256:</span> <code>${escapeHtml(cert.certificateHash)}</code></div>
        </div>
      </section>`
    : `
      <section class="pending-box">
        <strong>Status: ${escapeHtml(changeOrder.status)}</strong> — Pending client digital sign-off via ScopeGuard 1-Click Approval Portal.
      </section>`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>${escapeHtml(changeOrder.code)} — ${escapeHtml(changeOrder.title)}</title>
  <style>
    * { box-sizing: border-box; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 32px; }
    .sheet { max-width: 860px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 40px; box-shadow: 0 4px 20px rgba(15,23,42,0.06); }
    .top { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #0f172a; padding-bottom: 20px; margin-bottom: 24px; }
    .brand { font-size: 20px; font-weight: 800; letter-spacing: -0.02em; }
    .doc-tag { font-size: 12px; text-transform: uppercase; letter-spacing: 0.08em; color: #059669; font-weight: 700; }
    h1 { margin: 6px 0 4px; font-size: 24px; }
    .muted { color: #64748b; font-size: 13px; margin-top: 4px; }
    .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-bottom: 24px; }
    .card { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px 16px; font-size: 13px; }
    .card p { margin: 4px 0; }
    .impact { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin-bottom: 24px; }
    .impact-box { border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px 14px; }
    .impact-box .lbl { font-size: 11px; text-transform: uppercase; color: #64748b; font-weight: 700; }
    .impact-box .val { font-size: 18px; font-weight: 700; margin-top: 4px; }
    .impact-box .delta { font-size: 12px; color: #059669; font-weight: 600; margin-top: 2px; }
    table { width: 100%; border-collapse: collapse; margin: 16px 0 20px; font-size: 13px; }
    th { text-align: left; background: #0f172a; color: #ffffff; padding: 10px 12px; font-size: 12px; }
    td { padding: 10px 12px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
    .num { text-align: right; white-space: nowrap; }
    .cap { text-transform: capitalize; }
    .totals { width: 320px; margin-left: auto; font-size: 13px; }
    .totals div { display: flex; justify-content: space-between; padding: 5px 0; border-bottom: 1px dashed #e2e8f0; }
    .totals .grand { font-size: 16px; font-weight: 800; border-top: 2px solid #0f172a; border-bottom: none; padding-top: 10px; }
    .terms { margin-top: 24px; padding: 14px 16px; background: #f8fafc; border-left: 4px solid #0f172a; font-size: 12px; color: #334155; }
    .cert-box { margin-top: 24px; padding: 18px; border: 2px solid #10b981; background: #ecfdf5; border-radius: 10px; font-size: 13px; }
    .cert-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; }
    .badge.approved { background: #059669; color: #fff; padding: 4px 10px; border-radius: 999px; font-size: 11px; font-weight: 700; }
    .mono, code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; word-break: break-all; }
    .hashes { margin-top: 10px; padding-top: 10px; border-top: 1px solid #a7f3d0; font-size: 11px; color: #065f46; }
    .pending-box { margin-top: 24px; padding: 14px 16px; border: 1px solid #f59e0b; background: #fffbeb; border-radius: 8px; font-size: 13px; color: #92400e; }
    .print-bar { max-width: 860px; margin: 0 auto 14px; text-align: right; }
    .print-bar button { background: #0f172a; color: #fff; border: none; padding: 8px 16px; border-radius: 6px; cursor: pointer; font-weight: 600; }
    @media print { body { background: #fff; padding: 0; } .sheet { border: none; box-shadow: none; } .print-bar { display: none; } }
  </style>
</head>
<body>
  <div class="print-bar"><button onclick="window.print()">Print / Save PDF</button></div>
  <main class="sheet">
    <header class="top">
      <div>
        <div class="doc-tag">SOW Change Order Addendum</div>
        <h1>${escapeHtml(changeOrder.code)} (v${escapeHtml(changeOrder.version)}) — ${escapeHtml(changeOrder.title)}</h1>
        <div class="muted">${escapeHtml(changeOrder.summary || 'Formal modification to Statement of Work')}</div>
      </div>
      <div style="text-align:right">
        <div class="brand">${escapeHtml(agency.agencyName)}</div>
        <div class="muted">${escapeHtml(agency.agencyEmail || '')}</div>
        <div class="muted">Issued: ${escapeHtml((changeOrder.sentAt || changeOrder.createdAt).slice(0, 10))}</div>
      </div>
    </header>

    <section class="grid-2">
      <div class="card">
        <p><strong>Client:</strong> ${escapeHtml(project.clientName)}</p>
        <p><strong>Primary Contact:</strong> ${escapeHtml(project.clientContactName || '—')} (${escapeHtml(project.clientContactEmail || '—')})</p>
        <p><strong>Reference SOW:</strong> ${escapeHtml(project.code)} — ${escapeHtml(project.name)}</p>
      </div>
      <div class="card">
        <p><strong>Change Order Status:</strong> ${escapeHtml(changeOrder.status)}</p>
        <p><strong>Rush Tier:</strong> ${escapeHtml(changeOrder.rushLevel)} (${escapeHtml(changeOrder.financials.rushFactor)}x)</p>
        <p><strong>Estimated Effort:</strong> ${escapeHtml(changeOrder.financials.totalHours)} hours</p>
      </div>
    </section>

    <section class="impact">
      <div class="impact-box">
        <div class="lbl">Change Order Total</div>
        <div class="val">${escapeHtml(formatMoney(changeOrder.financials.grandTotal, cur))}</div>
        <div class="delta">+${escapeHtml(changeOrder.financials.totalHours)} hrs scope addition</div>
      </div>
      <div class="impact-box">
        <div class="lbl">Contract Value Impact</div>
        <div class="val">${escapeHtml(formatMoney(afterValue, cur))}</div>
        <div class="delta">From ${escapeHtml(formatMoney(priorValue, cur))}</div>
      </div>
      <div class="impact-box">
        <div class="lbl">Target Delivery Date</div>
        <div class="val">${escapeHtml(afterEnd)}</div>
        <div class="delta">+${escapeHtml(changeOrder.scheduleImpactDays)} business days (was ${escapeHtml(beforeEnd)})</div>
      </div>
    </section>

    <table>
      <thead>
        <tr>
          <th style="width:40px">#</th>
          <th>Scope Deliverable / Line Item</th>
          <th>Type</th>
          <th class="num">Qty / Hrs</th>
          <th class="num">Rate</th>
          <th class="num">Line Total</th>
        </tr>
      </thead>
      <tbody>${itemRows}</tbody>
    </table>

    <section class="totals">
      <div><span>Base Subtotal</span><span>${escapeHtml(formatMoney(changeOrder.financials.baseSubtotal, cur))}</span></div>
      ${changeOrder.financials.rushSurcharge > 0 ? `<div><span>Rush Surcharge (${changeOrder.financials.rushFactor}x)</span><span>${escapeHtml(formatMoney(changeOrder.financials.rushSurcharge, cur))}</span></div>` : ''}
      ${changeOrder.financials.discountAmount > 0 ? `<div><span>Discount (${changeOrder.financials.discountPct}%)</span><span>-${escapeHtml(formatMoney(changeOrder.financials.discountAmount, cur))}</span></div>` : ''}
      ${changeOrder.financials.taxAmount > 0 ? `<div><span>Tax (${changeOrder.financials.taxPct}%)</span><span>${escapeHtml(formatMoney(changeOrder.financials.taxAmount, cur))}</span></div>` : ''}
      <div class="grand"><span>Total Change Order Fee</span><span>${escapeHtml(formatMoney(changeOrder.financials.grandTotal, cur))}</span></div>
    </section>

    <section class="terms">
      <strong>Terms &amp; Authorization:</strong> ${escapeHtml(changeOrder.terms || 'Standard SOW terms apply.')}
    </section>

    ${certificateSection}
  </main>
</body>
</html>`;
}

/**
 * Generates an Excel-ready UTF-8 BOM CSV report of all Change Orders and recovered revenue.
 */
export function exportChangeOrdersCsv({ projects = [], changeOrders = [] }) {
  const projectMap = new Map(projects.map((p) => [p.id, p]));
  const headers = [
    'ChangeOrderCode',
    'Version',
    'Status',
    'ProjectCode',
    'ProjectName',
    'ClientName',
    'Title',
    'Currency',
    'TotalHours',
    'BaseSubtotal',
    'RushSurcharge',
    'DiscountAmount',
    'TaxAmount',
    'GrandTotal',
    'ScheduleImpactDays',
    'CreatedAt',
    'SentAt',
    'RespondedAt',
    'SignerName',
    'SignerEmail',
    'PONumber',
    'CertificateId',
    'CertificateHash'
  ];

  const rows = changeOrders.map((co) => {
    const p = projectMap.get(co.projectId) || {};
    const cert = co.approvalCertificate || {};
    return [
      co.code,
      co.version,
      co.status,
      p.code || '',
      p.name || '',
      p.clientName || '',
      co.title,
      co.financials?.currency || 'USD',
      co.financials?.totalHours ?? 0,
      co.financials?.baseSubtotal ?? 0,
      co.financials?.rushSurcharge ?? 0,
      co.financials?.discountAmount ?? 0,
      co.financials?.taxAmount ?? 0,
      co.financials?.grandTotal ?? 0,
      co.scheduleImpactDays ?? 0,
      co.createdAt || '',
      co.sentAt || '',
      co.respondedAt || '',
      cert.signerName || '',
      cert.signerEmail || '',
      cert.poNumber || '',
      cert.certificateId || '',
      cert.certificateHash || ''
    ]
      .map(escapeCsvCell)
      .join(',');
  });

  // Prepend UTF-8 BOM (EF BB BF) for seamless Microsoft Excel opening
  return `\uFEFF${headers.join(',')}\r\n${rows.join('\r\n')}\r\n`;
}
