'use strict';

(function () {
  const MICROS_PER_USD = 1_000_000;

  function $(id) {
    return document.getElementById(id);
  }

  function formatUsd(micros) {
    const n = Math.trunc(Number(micros) || 0);
    const sign = n < 0 ? '-' : '';
    const abs = Math.abs(n) / MICROS_PER_USD;
    return `${sign}$${abs.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  }

  function escapeText(v) {
    return String(v ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function setStatus(msg, type = 'ok') {
    const el = $('portal-status');
    el.textContent = msg;
    el.className = `status-banner ${type}`;
  }

  async function loadShowback() {
    const token = $('portal-token-input').value.trim();
    const pin = $('portal-pin-input').value.trim();
    if (!token) {
      setStatus('A signed FFSP1 portal token is required.', 'error');
      return;
    }
    const headers = { 'X-Portal-Token': token };
    if (pin) headers['X-Portal-PIN'] = pin;

    const res = await fetch('/api/portal/showback', { headers });
    const data = await res.json();
    if (!res.ok) {
      setStatus(data.error || `Access denied (HTTP ${res.status})`, 'error');
      return;
    }

    $('portal-status').className = 'status-banner hidden';
    $('portal-pin-card').classList.add('hidden');
    $('portal-content').classList.remove('hidden');
    $('portal-csv-btn').classList.remove('hidden');

    $('portal-title').textContent = data.label;
    $('portal-subtitle').textContent = `${data.workspaceName} • Scope: ${data.scopeType} (${data.scopeKey}) • Fiscal Period: ${data.fiscalMonth}`;

    $('portal-kpis').innerHTML = [
      { label: 'Fully-Loaded Spend', val: formatUsd(data.spend.fullyLoadedMicros), meta: `Direct: ${formatUsd(data.spend.directMicros)}` },
      { label: 'Shared Platform Allocation', val: formatUsd(data.spend.sharedAllocatedMicros), meta: 'Exact Hamilton Apportionment' },
      { label: 'AI / LLM Spend', val: formatUsd(data.spend.aiMicros), meta: `${data.spend.aiSharePct}% of direct spend` },
      { label: 'Cloud Infrastructure', val: formatUsd(data.spend.cloudMicros), meta: `${data.spend.lineItemCount} FOCUS line items` }
    ].map((k) => `
      <div class="kpi-card">
        <div class="kpi-label">${escapeText(k.label)}</div>
        <div class="kpi-value">${escapeText(k.val)}</div>
        <div class="kpi-meta">${escapeText(k.meta)}</div>
      </div>
    `).join('');

    $('portal-services-body').innerHTML = Object.entries(data.byService).map(([svc, val]) => `
      <tr>
        <td>${escapeText(svc)}</td>
        <td class="num">${escapeText(formatUsd(val))}</td>
      </tr>
    `).join('') || '<tr><td colspan="2">No spend recorded in scope.</td></tr>';

    $('portal-budgets-body').innerHTML = data.budgets.map((b) => `
      <tr>
        <td>${escapeText(b.name)}</td>
        <td class="num">${escapeText(formatUsd(b.actualMicros))} / ${escapeText(formatUsd(b.limitMicros))}</td>
        <td class="num">${escapeText(b.utilizationPct)}%</td>
        <td>${escapeText(b.killSwitchState)}</td>
      </tr>
    `).join('') || '<tr><td colspan="4">No scoped budgets configured.</td></tr>';

    $('portal-cert-box').textContent = data.certifiedStatement
      ? JSON.stringify({
        certId: data.certifiedStatement.certId,
        certType: data.certifiedStatement.certType,
        kid: data.certifiedStatement.kid,
        issuedAt: data.certifiedStatement.issuedAt,
        payloadSha256: data.certifiedStatement.payloadSha256
      }, null, 2)
      : 'No certified FFSH1 statement issued yet for this scope.';
  }

  $('portal-unlock-form').addEventListener('submit', (ev) => {
    ev.preventDefault();
    loadShowback().catch((err) => setStatus(err.message, 'error'));
  });

  $('portal-csv-btn').addEventListener('click', () => {
    const token = encodeURIComponent($('portal-token-input').value.trim());
    const pin = encodeURIComponent($('portal-pin-input').value.trim());
    window.open(`/api/portal/export.csv?token=${token}&pin=${pin}`, '_blank', 'noopener');
  });

  const params = new URLSearchParams(window.location.search);
  const urlToken = params.get('token');
  if (urlToken) {
    $('portal-token-input').value = urlToken;
    loadShowback().catch(() => { /* wait for PIN if required */ });
  }
})();
