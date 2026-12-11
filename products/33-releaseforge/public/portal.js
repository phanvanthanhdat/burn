(() => {
  'use strict';

  const params = new URLSearchParams(location.search);
  const cabToken = params.get('cabToken') || '';
  const slug = params.get('slug') || '';
  let portalToken = sessionStorage.getItem('rf_portal_token') || '';

  const $ = (id) => document.getElementById(id);

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function toast(msg) {
    const t = $('toast');
    t.textContent = msg;
    t.style.display = 'block';
    setTimeout(() => { t.style.display = 'none'; }, 3000);
  }

  async function loadCabPortal() {
    $('changelogSection').style.display = 'none';
    $('cabCard').style.display = 'block';
    $('freezePill').textContent = 'CAB Sign-Off';
    const res = await fetch(`/api/portal/cab?token=${encodeURIComponent(cabToken)}`);
    const data = await res.json();
    if (!res.ok) {
      $('cabDetails').innerHTML = `<p style="color:#f87171">${esc(data.error || 'Invalid CAB token')}</p>`;
      return;
    }
    const r = data.release;
    $('portalTitle').textContent = `CAB Sign-Off: ${r.serviceName} ${r.version}`;
    $('portalSubtitle').textContent = `Reviewer: ${data.approver.email} (${data.approver.role})`;
    $('cabDetails').innerHTML = `
      <p><strong>${esc(r.title)}</strong></p>
      <p style="font-size:13px;color:var(--muted)">
        Env: <code>${esc(r.environment)}</code> • Type: <code>${esc(r.changeType)}</code> •
        Risk: <strong>${esc(r.risk?.score)} (${esc(r.risk?.tier)})</strong> •
        Quorum: ${data.cabStatus.receivedApprovals}/${data.cabStatus.requiredApprovals}
      </p>
      <p style="font-size:13px"><strong>Rollback Plan:</strong> ${esc(r.rollbackPlan || 'Not provided')}</p>
    `;
  }

  async function submitPortalCab(decision) {
    const res = await fetch('/api/portal/cab/decide', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: cabToken, decision, comment: $('cabPortalComment').value })
    });
    const data = await res.json();
    $('cabResultBox').style.display = 'block';
    $('cabResultBox').textContent = JSON.stringify(data, null, 2);
    toast(res.ok ? `Decision "${decision}" recorded` : (data.error || 'Action failed'));
  }

  async function loadPublicChangelog() {
    const url = slug ? `/api/public/changelog?slug=${encodeURIComponent(slug)}` : '/api/public/changelog';
    const headers = portalToken ? { 'X-Portal-Token': portalToken } : {};
    const res = await fetch(url, { headers });
    const data = await res.json();
    if (res.status === 401 && data.pinRequired) {
      $('pinCard').style.display = 'block';
      $('changelogSection').style.display = 'none';
      $('freezePill').textContent = 'PIN Protected';
      return;
    }
    if (!res.ok) {
      toast(data.error || 'Failed to load changelog');
      return;
    }
    $('pinCard').style.display = 'none';
    $('changelogSection').style.display = 'block';
    $('portalTitle').textContent = `${data.workspace.name} — Release Notes`;
    $('freezePill').className = data.productionFreeze.frozen ? 'pill pill-red' : 'pill pill-green';
    $('freezePill').textContent = data.productionFreeze.frozen ? 'Production Freeze Active' : 'Releases Operational';

    $('serviceVersions').innerHTML = (data.services || [])
      .map((s) => `<div class="card" style="padding:12px"><div class="kpi-label">${esc(s.name)}</div><div style="font-size:18px;font-weight:700;margin-top:4px">${esc(s.currentProdVersion)}</div></div>`)
      .join('');

    $('changelogList').innerHTML = (data.releases || [])
      .map((r) => `<div style="padding:12px 0;border-bottom:1px solid var(--border)">
        <div style="display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap">
          <strong>${esc(r.serviceName)} <code>${esc(r.version)}</code> — ${esc(r.title)}</strong>
          <small style="color:var(--muted)">${esc(r.deployedAt || '')}</small>
        </div>
        <p style="margin:6px 0 4px;font-size:13px">${esc(r.publicReleaseNotes)}</p>
        ${r.certified ? `<span class="pill pill-green">SOC2 CC8.1 Signed (${esc(r.certificateFingerprint)})</span>` : ''}
      </div>`)
      .join('') || '<p style="color:var(--muted)">No published customer release notes yet.</p>';
  }

  $('unlockPinBtn').addEventListener('click', async () => {
    const res = await fetch('/api/portal/unlock', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pin: $('pinInput').value })
    });
    const data = await res.json();
    if (!res.ok) {
      toast(data.error || 'Invalid PIN');
      return;
    }
    portalToken = data.portalToken;
    sessionStorage.setItem('rf_portal_token', portalToken);
    loadPublicChangelog();
  });

  $('portalCabApproveBtn').addEventListener('click', () => submitPortalCab('approved'));
  $('portalCabRejectBtn').addEventListener('click', () => submitPortalCab('rejected'));

  if (cabToken) {
    loadCabPortal();
  } else {
    loadPublicChangelog();
  }
})();
