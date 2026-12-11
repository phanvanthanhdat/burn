(function () {
  'use strict';

  const params = new URLSearchParams(window.location.search);
  const slug = params.get('slug') || 'cloudpulse';
  let buyerToken = params.get('token') || '';
  let buyerPin = '';

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  async function loadTrustCenter() {
    const res = await fetch(`/api/portal/trust?slug=${encodeURIComponent(slug)}`);
    const data = await res.json();
    if (!res.ok) {
      document.getElementById('portalTitle').textContent = data.error || 'Trust Center Not Found';
      return;
    }

    document.getElementById('portalTitle').textContent = data.workspace.name;
    document.getElementById('portalTagline').textContent = data.workspace.tagline;
    document.getElementById('portalGradeBadge').textContent = `Security Posture ${data.postureSummary.postureScore}/100 (${data.postureSummary.grade})`;
    document.getElementById('portalMeta').textContent =
      `Security Contact: ${data.workspace.securityEmail} • Data Residency: ${(data.workspace.dataResidency || []).join(', ')}`;
    document.getElementById('buyerPackLink').href = `/api/portal/security-pack?slug=${encodeURIComponent(slug)}`;

    document.getElementById('portalKpis').innerHTML = [
      { label: 'Security Posture', val: `${data.postureSummary.postureScore}/100`, sub: `Grade ${data.postureSummary.grade}` },
      { label: 'Certifications', val: `${data.postureSummary.certifiedFrameworks}/${data.postureSummary.totalFrameworks}`, sub: 'Audited & Verified' },
      { label: 'Controls Passing', val: `${data.postureSummary.passRatePct}%`, sub: `${data.postureSummary.passingCount} of ${data.postureSummary.totalControls} controls` },
      { label: 'Subprocessors', val: `${data.subprocessors.length}`, sub: 'Published GDPR Art. 28 list' }
    ].map((k) => `<div class="card"><div class="kpi-label">${esc(k.label)}</div><div class="kpi-value">${esc(k.val)}</div><div class="kpi-sub">${esc(k.sub)}</div></div>`).join('');

    document.getElementById('portalFrameworksBody').innerHTML = data.frameworks.map((f) => `
      <tr>
        <td><strong>${esc(f.code)}</strong> — ${esc(f.name)}</td>
        <td><span class="badge badge-${esc(f.status)}">${esc(f.status)}</span></td>
        <td>${esc(f.auditor || '—')}</td>
        <td class="mono">${esc(f.certificateId || '—')}</td>
        <td class="mono">${esc(f.expiresAt ? String(f.expiresAt).slice(0, 10) : 'Continuous')}</td>
      </tr>
    `).join('');

    document.getElementById('portalDocsBody').innerHTML = data.documents.map((d) => `
      <tr>
        <td><strong>${esc(d.title)}</strong><div style="font-size:12px;color:#94a3b8;">${esc(d.description)}</div></td>
        <td>${esc(d.category)}</td>
        <td><span class="badge badge-${esc(d.accessLevel)}">${esc(d.accessLevel)}</span></td>
        <td class="mono">v${d.version}</td>
        <td>
          ${d.accessLevel === 'public'
            ? `<a class="btn btn-sm btn-secondary" href="/api/portal/documents/${encodeURIComponent(d.id)}/download" target="_blank">Download</a>`
            : `<a class="btn btn-sm" href="#request-access-section">Request via NDA</a>`}
        </td>
      </tr>
    `).join('');

    document.getElementById('portalControlsBody').innerHTML = data.controls.map((c) => `
      <tr>
        <td class="mono">${esc(c.code)}</td>
        <td><strong>${esc(c.title)}</strong><div style="font-size:12px;color:#94a3b8;">${esc(c.description)}</div></td>
        <td>${esc(c.category)}</td>
        <td class="mono">${esc((c.frameworkCodes || []).join(', '))}</td>
        <td><span class="badge badge-${esc(c.status)}">${esc(c.status)}</span></td>
      </tr>
    `).join('');

    document.getElementById('portalSubprocessorsBody').innerHTML = data.subprocessors.map((s) => `
      <tr>
        <td><strong>${esc(s.name)}</strong></td>
        <td>${esc(s.purpose)}</td>
        <td>${esc((s.regions || []).join(', '))}</td>
        <td><span class="badge badge-${esc(s.status)}">${esc(s.status)}</span></td>
      </tr>
    `).join('');

    document.getElementById('portalNdaText').textContent = data.nda.text;
  }

  async function loadBuyerRoom() {
    if (!buyerToken) return;
    const section = document.getElementById('buyerRoomSection');
    section.style.display = 'block';
    const headers = { Authorization: `Bearer ${buyerToken}` };
    if (buyerPin) headers['X-Portal-Pin'] = buyerPin;
    const res = await fetch('/api/portal/room', { headers });
    const data = await res.json();
    if (res.status === 403 && data.pinRequired) {
      document.getElementById('pinGateBox').style.display = 'block';
      document.getElementById('buyerRoomBody').innerHTML = '';
      return;
    }
    if (!res.ok) {
      document.getElementById('buyerRoomBody').innerHTML = `<div style="color:#f87171;">${esc(data.error || 'Access denied')}</div>`;
      return;
    }
    document.getElementById('pinGateBox').style.display = 'none';
    const pinParam = buyerPin ? `&pin=${encodeURIComponent(buyerPin)}` : '';
    document.getElementById('buyerRoomBody').innerHTML = `
      <p style="margin-top:0;">Welcome, <strong>${esc(data.grant.buyerName)}</strong> (${esc(data.grant.buyerCompany)}) • Grant Expires: <span class="mono">${esc(String(data.grant.expiresAt || '').slice(0, 10))}</span></p>
      <div class="mono" style="background:#020617;padding:10px;border-radius:6px;margin-bottom:12px;word-break:break-all;">
        <strong>Ed25519 NDA Receipt (${esc(data.grant.ndaReceipt?.kid || '')}):</strong> ${esc(data.grant.ndaReceipt?.receipt || '')}
      </div>
      <table>
        <thead><tr><th>Approved Confidential Document</th><th>Tier</th><th>Action</th></tr></thead>
        <tbody>
          ${data.documents.map((d) => `
            <tr>
              <td><strong>${esc(d.title)}</strong> (v${d.version})</td>
              <td><span class="badge badge-${esc(d.accessLevel)}">${esc(d.accessLevel)}</span></td>
              <td><a class="btn btn-sm btn-success" target="_blank" href="/api/portal/documents/${encodeURIComponent(d.id)}/download?token=${encodeURIComponent(buyerToken)}${pinParam}">Download Watermarked Copy</a></td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;
  }

  document.getElementById('unlockPinBtn').addEventListener('click', async () => {
    const pin = document.getElementById('portalPinInput').value.trim();
    const res = await fetch('/api/portal/unlock', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${buyerToken}` },
      body: JSON.stringify({ pin })
    });
    if (res.ok) {
      buyerPin = pin;
      loadBuyerRoom();
    } else {
      alert('Invalid PIN');
    }
  });

  document.getElementById('accessRequestForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const body = Object.fromEntries(fd.entries());
    body.ndaAccepted = fd.get('ndaAccepted') === 'on';
    const res = await fetch(`/api/portal/access-requests?slug=${encodeURIComponent(slug)}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });
    const data = await res.json();
    const out = document.getElementById('accessRequestResult');
    if (!res.ok) {
      out.innerHTML = `<span style="color:#f87171;">${esc(data.error)}</span>`;
      return;
    }
    out.innerHTML = `<span style="color:#34d399;">${esc(data.message)} (Ed25519 NDA Receipt signed: ${esc(data.request.ndaReceipt?.kid || '')})</span>`;
    if (data.portalToken) {
      buyerToken = data.portalToken;
      loadBuyerRoom();
    }
    e.target.reset();
  });

  document.getElementById('subscribeForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const res = await fetch(`/api/portal/subscribe?slug=${encodeURIComponent(slug)}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(Object.fromEntries(fd.entries()))
    });
    const data = await res.json();
    const out = document.getElementById('subscribeResult');
    if (!res.ok) {
      out.textContent = data.error || 'Subscription failed';
      return;
    }
    out.textContent = `Subscribed to subprocessor & security updates (ID: ${data.subscriberId})`;
    e.target.reset();
  });

  loadTrustCenter();
  if (buyerToken) loadBuyerRoom();
})();
