// ScopeGuard — 1-Click Client Approval Portal Script (Zero-Dependency)

const CURRENCY_SYMBOL = {
  USD: '$',
  EUR: '€',
  GBP: '£',
  AUD: 'A$',
  CAD: 'C$',
  SGD: 'S$',
  VND: '₫'
};

function fmtMoney(val, cur = 'USD') {
  const num = Number(val || 0);
  const sym = CURRENCY_SYMBOL[cur] || '$';
  const decimals = cur === 'VND' ? 0 : 2;
  const formatted = num.toLocaleString('en-US', {
    minimumFractionDigits: decimals,
    maximumFractionDigits: decimals
  });
  return cur === 'VND' ? `${formatted} ${sym}` : `${sym}${formatted}`;
}

function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function getTokenFromPath() {
  const parts = window.location.pathname.split('/').filter(Boolean);
  return parts[1] ? decodeURIComponent(parts[1]) : '';
}

function renderPortal(data) {
  const root = document.getElementById('portalRoot');
  const { agency, project, impactComparison: imp, changeOrder: co, canRespond } = data;
  const cur = co.financials.currency || project.currency || 'USD';

  const itemsHtml = co.financials.items
    .map(
      (it) => `
      <tr>
        <td>
          <strong>${esc(it.title)}</strong>
          ${it.description ? `<div class="muted" style="font-size:12px;">${esc(it.description)}</div>` : ''}
        </td>
        <td style="text-transform:capitalize;">${esc(it.billingType)}</td>
        <td class="num">${esc(it.quantity)}</td>
        <td class="num">${esc(fmtMoney(it.unitRate, cur))}</td>
        <td class="num"><strong>${esc(fmtMoney(it.lineTotal, cur))}</strong></td>
      </tr>`
    )
    .join('');

  const cert = co.approvalCertificate;
  const certHtml = cert
    ? `
      <section class="cert-box">
        <strong style="color:#065f46;font-size:15px;">Cryptographically Verified Digital Approval Receipt</strong>
        <p style="margin:8px 0;">
          Approved by <strong>${esc(cert.signerName)}</strong> (${esc(cert.signerEmail)}) on <strong>${esc(cert.signedAt)}</strong>
          ${cert.poNumber ? ` · PO: <strong>${esc(cert.poNumber)}</strong>` : ''}
        </p>
        <div class="mono"><strong>Certificate ID:</strong> ${esc(cert.certificateId)}</div>
        <div class="mono"><strong>Document Snapshot SHA-256:</strong> ${esc(cert.documentSnapshotHash)}</div>
        <div class="mono"><strong>Certificate SHA-256:</strong> ${esc(cert.certificateHash)}</div>
        <div style="margin-top:12px;">
          <button class="btn btn-decline" onclick="window.print()">Print Signed Receipt</button>
        </div>
      </section>`
    : '';

  const respondPanel = canRespond
    ? `
      <section class="action-panel">
        <h3 style="margin:0 0 12px;">1-Click Digital Sign-Off</h3>
        <div class="form-grid">
          <label>Full Name (Required to Approve)
            <input type="text" id="signerName" value="${esc(project.clientContactName || '')}" required />
          </label>
          <label>Work Email (Required to Approve)
            <input type="email" id="signerEmail" value="${esc(project.clientContactEmail || '')}" required />
          </label>
          <label>Title / Role (Optional)
            <input type="text" id="signerTitle" placeholder="e.g. VP Product" />
          </label>
          <label>PO Number (Optional)
            <input type="text" id="poNumber" placeholder="e.g. PO-2026-104" />
          </label>
          <label class="span-2">Notes / Revision Feedback (Required if requesting revision)
            <textarea id="clientComment" rows="2" placeholder="Optional approval note, or specify requested adjustments..."></textarea>
          </label>
        </div>
        <div id="portalError" style="color:#dc2626;font-size:13px;font-weight:600;margin-bottom:8px;"></div>
        <div class="btn-row">
          <button class="btn btn-approve" id="btnApprove">Approve &amp; E-Sign Change Order</button>
          <button class="btn btn-revise" id="btnRevise">Request Revision</button>
          <button class="btn btn-decline" id="btnDecline">Decline (Keep Original Scope)</button>
        </div>
      </section>`
    : '';

  root.innerHTML = `
    <header class="portal-header">
      <div class="agency-mark">
        <div class="agency-avatar">${esc(agency.initials || 'SG')}</div>
        <div>
          <div style="font-weight:800;font-size:16px;">${esc(agency.name)}</div>
          <div style="font-size:12px;color:#94a3b8;">Change Order Approval Portal · ${esc(project.code)}</div>
        </div>
      </div>
      <span class="status-pill status-${esc(co.status)}">${esc(co.status)}</span>
    </header>

    <div class="portal-body">
      <div class="muted">${esc(co.code)} (Version ${co.version}) · Prepared for ${esc(project.clientName)}</div>
      <h1>${esc(co.title)}</h1>
      <p class="muted">${esc(co.summary || '')}</p>

      <section class="impact-grid">
        <div class="impact-card">
          <div class="impact-lbl">Change Order Fee</div>
          <div class="impact-val">${esc(fmtMoney(co.financials.grandTotal, cur))}</div>
          <div class="impact-delta">+${co.financials.totalHours} estimated hours</div>
        </div>
        <div class="impact-card">
          <div class="impact-lbl">Updated Contract Value</div>
          <div class="impact-val">${esc(fmtMoney(imp.afterContractValue, cur))}</div>
          <div class="impact-delta">Was ${esc(fmtMoney(imp.beforeContractValue, cur))}</div>
        </div>
        <div class="impact-card">
          <div class="impact-lbl">Updated Delivery Date</div>
          <div class="impact-val">${esc(imp.afterEndDate || 'TBD')}</div>
          <div class="impact-delta">+${imp.deltaBusinessDays} business days (was ${esc(imp.beforeEndDate || 'TBD')})</div>
        </div>
      </section>

      <table>
        <thead>
          <tr>
            <th>Additional Scope Deliverable</th>
            <th>Type</th>
            <th class="num">Qty / Hrs</th>
            <th class="num">Rate</th>
            <th class="num">Total</th>
          </tr>
        </thead>
        <tbody>${itemsHtml}</tbody>
      </table>

      <section class="totals">
        <div><span>Base Subtotal</span><span>${esc(fmtMoney(co.financials.baseSubtotal, cur))}</span></div>
        ${co.financials.rushSurcharge > 0 ? `<div><span>Rush Surcharge (${co.financials.rushFactor}x)</span><span>${esc(fmtMoney(co.financials.rushSurcharge, cur))}</span></div>` : ''}
        ${co.financials.discountAmount > 0 ? `<div><span>Discount (${co.financials.discountPct}%)</span><span>-${esc(fmtMoney(co.financials.discountAmount, cur))}</span></div>` : ''}
        ${co.financials.taxAmount > 0 ? `<div><span>Tax (${co.financials.taxPct}%)</span><span>${esc(fmtMoney(co.financials.taxAmount, cur))}</span></div>` : ''}
        <div class="grand"><span>Total Change Order Fee</span><span>${esc(fmtMoney(co.financials.grandTotal, cur))}</span></div>
      </section>

      <section class="terms-box">
        <strong>Terms &amp; Authorization:</strong> ${esc(co.terms || '')}
      </section>

      ${certHtml}
      ${respondPanel}
    </div>
  `;

  if (canRespond) {
    document.getElementById('btnApprove').addEventListener('click', () => submitDecision('approve'));
    document.getElementById('btnRevise').addEventListener('click', () => submitDecision('request_revision'));
    document.getElementById('btnDecline').addEventListener('click', () => submitDecision('decline'));
  }
}

async function submitDecision(action) {
  const token = getTokenFromPath();
  const errEl = document.getElementById('portalError');
  errEl.textContent = '';

  const payload = {
    action,
    signerName: document.getElementById('signerName').value.trim(),
    signerEmail: document.getElementById('signerEmail').value.trim(),
    signerTitle: document.getElementById('signerTitle').value.trim(),
    poNumber: document.getElementById('poNumber').value.trim(),
    comment: document.getElementById('clientComment').value.trim()
  };

  try {
    const res = await fetch(`/api/portal/${encodeURIComponent(token)}/respond`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (!res.ok) {
      errEl.textContent = data.error || 'Could not record response.';
      return;
    }
    renderPortal(data.portalView);
  } catch (err) {
    errEl.textContent = err.message;
  }
}

async function initPortal() {
  const token = getTokenFromPath();
  const root = document.getElementById('portalRoot');
  if (!token) {
    root.innerHTML = '<div class="error-box"><h2>Missing Approval Token</h2><p>Please use the full magic link provided by your agency.</p></div>';
    return;
  }

  try {
    const res = await fetch(`/api/portal/${encodeURIComponent(token)}`, {
      headers: { Accept: 'application/json' }
    });
    const data = await res.json();
    if (!res.ok) {
      root.innerHTML = `<div class="error-box"><h2>Approval Link Unavailable</h2><p>${esc(data.error || 'This link may have expired or been superseded by a newer revision.')}</p></div>`;
      return;
    }
    renderPortal(data);
  } catch (err) {
    root.innerHTML = `<div class="error-box"><h2>Connection Error</h2><p>${esc(err.message)}</p></div>`;
  }
}

initPortal();
