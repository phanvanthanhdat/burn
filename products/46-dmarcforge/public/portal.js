'use strict';

(function initClientPortal() {
  const $ = (id) => document.getElementById(id);
  const params = new URLSearchParams(window.location.search);
  if (params.get('token')) {
    $('portal-token').value = params.get('token');
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function td(text, badgeClass = null) {
    const cell = document.createElement('td');
    if (badgeClass) {
      const span = document.createElement('span');
      span.className = `badge ${badgeClass}`;
      span.textContent = text;
      cell.appendChild(span);
    } else {
      cell.textContent = text;
    }
    return cell;
  }

  $('btn-portal-unlock').addEventListener('click', async () => {
    const errEl = $('portal-error');
    errEl.classList.add('hidden');
    try {
      const res = await fetch('/api/v1/portal/unlock', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          token: $('portal-token').value.trim(),
          pin: $('portal-pin-input').value.trim()
        })
      });
      const data = await res.json();
      if (!res.ok) {
        errEl.textContent = `${data.code || res.status}: ${data.error || 'Unlock failed'}`;
        errEl.classList.remove('hidden');
        return;
      }

      $('portal-unlock-card').classList.add('hidden');
      $('portal-report-area').classList.remove('hidden');
      $('portal-title').textContent = `${data.domain} — ${data.clientName} (Grade ${data.grade} / ${data.score}/100)`;

      const kpis = $('portal-kpis');
      clearEl(kpis);
      const items = [
        { label: 'Deliverability Score', value: `${data.score}/100 (${data.grade})` },
        { label: 'DMARC Policy', value: `p=${data.dmarc.policy} (${data.dmarc.pct}%)` },
        { label: 'SPF Lookups', value: `${data.spf.dnsLookups}/10 ${data.spf.permError ? 'PERMERROR' : 'SAFE'}` },
        { label: 'Aligned Pass Rate', value: `${data.telemetry.alignedPassRatePct}%` }
      ];
      for (const item of items) {
        const card = document.createElement('div');
        card.className = 'card kpi';
        const l = document.createElement('div');
        l.className = 'label';
        l.textContent = item.label;
        const v = document.createElement('div');
        v.className = 'value';
        v.textContent = item.value;
        card.append(l, v);
        kpis.appendChild(card);
      }

      const body = $('portal-senders-body');
      clearEl(body);
      for (const s of data.telemetry.senders) {
        const tr = document.createElement('tr');
        const cls = s.classification === 'ALIGNED_PASS' ? 'badge-ok'
          : s.classification === 'SHADOW_IT_UNALIGNED' ? 'badge-warn' : 'badge-danger';
        tr.append(td(s.espName), td(s.sourceIp), td(s.classification, cls), td(String(s.count)), td(s.lastDisposition));
        body.appendChild(tr);
      }

      $('portal-dns-zone').textContent = data.dnsZoneBlueprint;
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove('hidden');
    }
  });
})();
