(() => {
  'use strict';

  const params = new URLSearchParams(window.location.search);
  const slug = params.get('slug') || '';
  let sessionToken = params.get('token') || '';
  const overageToken = params.get('overageToken') || '';

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function fmtCents(cents, currency = 'USD') {
    const val = Number(cents || 0) / 100;
    const sym = currency === 'EUR' ? '€' : currency === 'GBP' ? '£' : '$';
    return `${val < 0 ? '-' : ''}${sym}${Math.abs(val).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  }

  function fmtMin(minutes) {
    const m = Math.round(Number(minutes || 0));
    const h = Math.floor(Math.abs(m) / 60);
    const r = Math.abs(m) % 60;
    return `${m < 0 ? '-' : ''}${h}h ${String(r).padStart(2, '0')}m`;
  }

  function toast(msg, isError = false) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.className = `toast show${isError ? ' error' : ''}`;
    clearTimeout(toast._t);
    toast._t = setTimeout(() => { el.className = 'toast'; }, 4200);
  }

  function renderPinGate(data) {
    document.getElementById('portal-title').textContent = `${data.retainer.clientName} — ${data.retainer.name}`;
    document.getElementById('portal-subtitle').textContent = `${data.workspaceName} • PIN-Protected Client Retainer Portal`;
    document.getElementById('portal-root').innerHTML = `
      <div class="card" style="max-width:460px;margin:24px auto">
        <h3 style="margin-top:0">Enter Portal Access PIN</h3>
        <p class="muted" style="font-size:13px">This retainer dashboard is PIN-protected by your agency.</p>
        <form id="form-unlock-pin">
          <label style="margin-bottom:12px">Access PIN<input name="pin" type="password" required placeholder="Enter PIN" /></label>
          <button class="btn primary" type="submit">Unlock Retainer Portal</button>
        </form>
      </div>
    `;
    document.getElementById('form-unlock-pin').addEventListener('submit', async (e) => {
      e.preventDefault();
      const pin = new FormData(e.target).get('pin');
      try {
        const res = await fetch(`/api/portal/retainer/${encodeURIComponent(data.retainer.slug)}/unlock`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ pin })
        });
        const body = await res.json();
        if (!res.ok) throw new Error(body.error || 'Invalid PIN');
        sessionToken = body.token;
        renderRetainerPortal(body);
      } catch (err) {
        toast(err.message, true);
      }
    });
  }

  function renderRetainerPortal(data) {
    const r = data.retainer;
    const p = data.period;
    const f = data.forecast;
    document.getElementById('portal-title').textContent = `${r.clientName} — ${r.name}`;
    document.getElementById('portal-subtitle').textContent = `${data.workspaceName} • Period ${p.label} (${p.status.toUpperCase()})`;

    const stmtUrl = `/api/portal/statement/${encodeURIComponent(r.slug)}${sessionToken ? `?token=${encodeURIComponent(sessionToken)}` : ''}`;
    document.getElementById('portal-actions').innerHTML = `<a class="btn primary" href="${stmtUrl}" target="_blank">Print A4 Retainer Statement</a>`;

    const pct = Math.min(100, Number(p.burnPctOfIncluded || 0));
    const cls = p.burnPctOfIncluded >= 100 ? 'danger' : p.burnPctOfIncluded >= 85 ? 'warn' : 'ok';

    const entryRows = (data.entries || [])
      .map((e) => `<tr>
        <td>${esc(e.workDate)}</td>
        <td>${esc(e.memberName)} <span class="muted">(${esc(e.roleName)})</span></td>
        <td><span class="pill muted">${esc(e.taskCategory)}</span></td>
        <td>${esc(e.description)}</td>
        <td class="num">${fmtMin(e.durationMinutes)}</td>
      </tr>`)
      .join('');

    const overageRows = (data.overages || [])
      .map((o) => `<tr>
        <td>${esc(o.reason)}</td>
        <td class="num">${fmtMin(o.requestedMinutes)}</td>
        <td class="num">${fmtCents(o.estimatedTotalCents, o.currency)}</td>
        <td><span class="pill ${o.status === 'approved' ? 'ok' : o.status === 'pending' ? 'warn' : 'danger'}">${esc(o.status)}</span></td>
        <td>${o.approvalCertificate ? `<code>${esc(o.approvalCertificate.claims?.certificateId || '')}</code>` : '—'}</td>
      </tr>`)
      .join('');

    document.getElementById('portal-root').innerHTML = `
      <div class="kpi-grid">
        <div class="card"><div class="kpi-label">Included Capacity</div><div class="kpi-value">${fmtMin(p.includedCapacityMinutes)}</div><div class="kpi-sub">Base ${fmtMin(p.baseMinutes)} + Rollover ${fmtMin(p.rolloverInMinutes)}</div></div>
        <div class="card"><div class="kpi-label">Billable Hours Burned</div><div class="kpi-value">${fmtMin(p.billableMinutes)}</div><div class="kpi-sub">${p.burnPctOfIncluded}% of included capacity</div></div>
        <div class="card"><div class="kpi-label">Remaining Authorized</div><div class="kpi-value">${fmtMin(p.remainingAuthorizedMinutes)}</div><div class="kpi-sub">Includes ${fmtMin(p.approvedOverageMinutes)} approved overage</div></div>
        <div class="card"><div class="kpi-label">Current Period Total</div><div class="kpi-value">${fmtCents(p.totalInvoiceCents, r.currency)}</div><div class="kpi-sub">Fee ${fmtCents(p.monthlyFeeCents, r.currency)} + Overage ${fmtCents(p.overageRevenueCents, r.currency)}</div></div>
      </div>

      <div class="card" style="margin-bottom:16px">
        <div class="section-head">
          <h3>Live Retainer Burn Pacing</h3>
          <span class="pill ${f.pacingStatus === 'exhausted' ? 'danger' : f.pacingStatus === 'hot_burn' ? 'warn' : 'ok'}">${esc(f.pacingStatus)}</span>
        </div>
        <div class="progress-track"><div class="progress-fill ${cls}" style="width:${pct}%"></div></div>
        <div style="display:flex;justify-content:space-between;font-size:12px;margin-top:8px" class="muted">
          <span>Month elapsed: ${f.elapsedPct}% (${f.remainingDays}d left)</span>
          <span>Rollover used first (FEFO): ${fmtMin(p.rolloverConsumedMinutes)}</span>
        </div>
      </div>

      <div class="card" style="margin-bottom:16px">
        <div class="section-head"><h3>Itemized Billable Work Log (${(data.entries || []).length})</h3></div>
        <table>
          <thead><tr><th>Date</th><th>Team</th><th>Category</th><th>Work Description</th><th class="num">Duration</th></tr></thead>
          <tbody>${entryRows || '<tr><td colspan="5" class="muted">No billable work logged yet.</td></tr>'}</tbody>
        </table>
      </div>

      <div class="card">
        <div class="section-head"><h3>Overage Pre-Approvals (${(data.overages || []).length})</h3></div>
        <table>
          <thead><tr><th>Scope Justification</th><th class="num">Extra Hours</th><th class="num">Amount</th><th>Status</th><th>Ed25519 Receipt</th></tr></thead>
          <tbody>${overageRows || '<tr><td colspan="5" class="muted">No overage requests in this period.</td></tr>'}</tbody>
        </table>
      </div>
    `;
  }

  function renderOverageApproval(data) {
    const o = data.overage;
    const r = data.retainer;
    const p = data.periodSummary;
    document.getElementById('portal-title').textContent = `Overage Pre-Approval — ${r?.clientName || ''}`;
    document.getElementById('portal-subtitle').textContent = `${data.workspaceName} • ${r?.name || ''} (${o.periodLabel})`;

    const certBlock = o.approvalCertificate
      ? `<div class="burn-card" style="margin-top:16px">
          <strong>Native Ed25519 Approval Certificate (RFOAC1)</strong><br/>
          <span class="muted">Certificate ID: <code>${esc(o.approvalCertificate.claims?.certificateId || '')}</code> &bull; Key ID: <code>${esc(o.approvalCertificate.kid)}</code></span>
          <pre class="code-box">${esc(o.approvalCertificate.certificate)}</pre>
        </div>`
      : '';

    const decisionForm = o.status === 'pending'
      ? `<form id="form-approve-overage" style="margin-top:16px">
          <div class="form-grid">
            <label>Your Full Name<input name="signerName" required placeholder="e.g. Jordan Lee" /></label>
            <label>Work Email<input name="signerEmail" type="email" required placeholder="jordan@client.com" /></label>
            <label>PO Number (optional)<input name="poNumber" placeholder="PO-2026-1042" /></label>
          </div>
          <label style="flex-direction:row;align-items:center;gap:8px;margin-bottom:14px;color:var(--text)">
            <input name="consentAccepted" type="checkbox" required style="width:auto" />
            I authorize ${esc(data.workspaceName)} to bill up to ${fmtMin(o.requestedMinutes)} (${fmtCents(o.estimatedTotalCents, o.currency)}) of extra retainer overage hours at ${fmtCents(o.rateCentsPerHour, o.currency)}/hr.
          </label>
          <div style="display:flex;gap:10px;flex-wrap:wrap">
            <button class="btn primary" type="submit">Approve Overage &amp; Issue Ed25519 Certificate</button>
            <button class="btn danger" type="button" id="btn-decline-overage">Decline Request</button>
          </div>
        </form>`
      : `<div class="burn-card" style="margin-top:16px">
          <strong>Status: <span class="pill ${o.status === 'approved' ? 'ok' : 'danger'}">${esc(o.status)}</span></strong>
          <div class="muted" style="margin-top:6px">Decided by ${esc(o.decidedByName || '—')} at ${esc(o.decidedAt || '—')}${o.poNumber ? ` • PO: ${esc(o.poNumber)}` : ''}</div>
        </div>`;

    document.getElementById('portal-root').innerHTML = `
      <div class="card">
        <div class="kpi-grid">
          <div class="card"><div class="kpi-label">Requested Extra Hours</div><div class="kpi-value">+${fmtMin(o.requestedMinutes)}</div><div class="kpi-sub">Rate: ${fmtCents(o.rateCentsPerHour, o.currency)}/hr</div></div>
          <div class="card"><div class="kpi-label">Authorized Overage Cap</div><div class="kpi-value">${fmtCents(o.estimatedTotalCents, o.currency)}</div><div class="kpi-sub">Billed only for actual minutes used</div></div>
          <div class="card"><div class="kpi-label">Current Period Burn</div><div class="kpi-value">${p ? `${p.burnPctOfIncluded}%` : '—'}</div><div class="kpi-sub">${p ? `${fmtMin(p.billableMinutes)} / ${fmtMin(p.includedCapacityMinutes)}` : ''}</div></div>
        </div>
        <h3>Scope Justification</h3>
        <p>${esc(o.reason)}</p>
        ${o.scopeSummary ? `<p class="muted">${esc(o.scopeSummary)}</p>` : ''}
        ${decisionForm}
        ${certBlock}
      </div>
    `;

    const form = document.getElementById('form-approve-overage');
    if (form) {
      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        const fd = new FormData(e.target);
        try {
          const res = await fetch(`/api/portal/overage/${encodeURIComponent(overageToken)}/approve`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              signerName: fd.get('signerName'),
              signerEmail: fd.get('signerEmail'),
              poNumber: fd.get('poNumber'),
              consentAccepted: fd.get('consentAccepted') === 'on'
            })
          });
          const body = await res.json();
          if (!res.ok) throw new Error(body.error || 'Approval failed');
          toast('Overage approved & Ed25519 RFOAC1 certificate issued!');
          await boot();
        } catch (err) {
          toast(err.message, true);
        }
      });

      document.getElementById('btn-decline-overage').addEventListener('click', async () => {
        try {
          const res = await fetch(`/api/portal/overage/${encodeURIComponent(overageToken)}/decline`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ signerName: 'Client Representative', declineReason: 'Declined via Client Portal' })
          });
          const body = await res.json();
          if (!res.ok) throw new Error(body.error || 'Decline failed');
          toast('Overage request declined. Hard-stop guardrail remains active.');
          await boot();
        } catch (err) {
          toast(err.message, true);
        }
      });
    }
  }

  async function boot() {
    const root = document.getElementById('portal-root');
    try {
      if (overageToken) {
        const res = await fetch(`/api/portal/overage/${encodeURIComponent(overageToken)}`);
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Invalid or expired overage link');
        renderOverageApproval(data);
        return;
      }
      if (sessionToken) {
        const res = await fetch(`/api/portal/session?token=${encodeURIComponent(sessionToken)}`);
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Session expired or revoked');
        renderRetainerPortal(data);
        return;
      }
      if (slug) {
        const res = await fetch(`/api/portal/retainer/${encodeURIComponent(slug)}`);
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Portal not found');
        if (data.pinRequired) {
          renderPinGate(data);
        } else {
          renderRetainerPortal(data);
        }
        return;
      }
      root.innerHTML = '<div class="card"><p class="muted">Provide <code>?slug=...</code>, <code>?token=...</code>, or <code>?overageToken=...</code> to open a client retainer portal.</p></div>';
    } catch (err) {
      root.innerHTML = `<div class="card"><h3 style="color:var(--danger);margin-top:0">Access Error</h3><p>${esc(err.message)}</p></div>`;
    }
  }

  boot();
})();
