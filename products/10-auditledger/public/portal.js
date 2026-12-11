(() => {
  'use strict';

  const params = new URLSearchParams(window.location.search);
  const portalToken = params.get('token') || '';
  const expandedIds = new Set();
  let currentEvents = [];

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');

  function fmtTime(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? String(iso) : d.toLocaleString(undefined, { hour12: false });
  }

  function showToast(msg, type = 'info') {
    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.textContent = String(msg);
    $('toast-stack').appendChild(el);
    setTimeout(() => el.remove(), 3500);
  }

  async function portalFetch(url) {
    const res = await fetch(url, {
      headers: { 'x-portal-token': portalToken },
      cache: 'no-store'
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function renderVerification(v) {
    const banner = $('portal-verify-banner');
    const pill = $('portal-verify-pill');
    const valid = Boolean(v?.valid);
    banner.classList.toggle('tampered', !valid);
    pill.className = `pill ${valid ? 'pill-verified' : 'pill-tampered'}`;
    pill.textContent = valid ? 'CHAIN VERIFIED' : 'TAMPER DETECTED';
    $('portal-verify-title').textContent = valid
      ? `SHA-256 hash chain verified across ${v.checked} events`
      : `Chain broken at seq #${v?.brokenAt?.seq}: ${v?.brokenAt?.reason}`;
    $('portal-verify-meta').textContent = `Head: ${String(v?.headHash || '—').slice(0, 28)}… · Latest Merkle Root: ${String(v?.latestCheckpoint?.merkleRoot || 'Not anchored yet').slice(0, 28)}`;
  }

  function renderEvents() {
    const tbody = $('portal-events-tbody');
    if (!currentEvents.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty-state">No audit events match your filter.</td></tr>';
      return;
    }

    tbody.innerHTML = currentEvents.map((ev) => {
      const expanded = expandedIds.has(ev.id);
      const row = `
        <tr>
          <td class="mono">
            <strong>#${esc(ev.seq)}</strong>
            <div class="field-hint">${esc(fmtTime(ev.occurredAt))}</div>
          </td>
          <td>
            <div class="mono" style="font-weight:700;">${esc(ev.action)}</div>
            <span class="tag-chip">${esc(ev.category)}</span>
            ${ev.redactedFields?.length ? `<span class="tag-chip" style="color:#fcd34d;">PII Scrubbed (${ev.redactedFields.length})</span>` : ''}
          </td>
          <td>
            <span class="pill pill-${esc(ev.severity)}">${esc(ev.severity)}</span>
            <span class="pill pill-${esc(ev.outcome)}">${esc(ev.outcome)}</span>
          </td>
          <td>
            <div>${esc(ev.actor?.name || ev.actor?.email || ev.actor?.id || 'system')}</div>
            <div class="field-hint mono">${esc(ev.actor?.email || '')} ${ev.context?.ip ? `· ${esc(ev.context.ip)}` : ''}</div>
          </td>
          <td class="mono">
            <div>${esc(ev.target?.type || '-')}:${esc(ev.target?.id || '-')}</div>
            <div class="field-hint">${esc(ev.target?.name || '')}</div>
          </td>
          <td>
            <div style="display:flex; gap:6px; flex-wrap:wrap;">
              <button class="btn btn-xs btn-ghost" data-toggle-detail="${esc(ev.id)}" type="button">${expanded ? 'Hide' : 'Diff / JSON'}</button>
              <button class="btn btn-xs btn-emerald" data-show-proof="${esc(ev.id)}" type="button">Merkle Proof</button>
            </div>
          </td>
        </tr>`;

      if (!expanded) return row;

      const diffsHtml = (ev.changes || []).length
        ? `<div class="diff-box">${ev.changes.map((c) => `
            <div class="diff-row">
              <span>${esc(c.path)}</span>
              <span class="pill pill-${c.op === 'added' ? 'success' : (c.op === 'removed' ? 'critical' : 'medium')}">${esc(c.op)}</span>
              <span class="diff-before">${esc(JSON.stringify(c.before))}</span>
              <span class="diff-after">${esc(JSON.stringify(c.after))}</span>
            </div>`).join('')}</div>`
        : '<div class="field-hint">No before/after field mutations attached.</div>';

      return `${row}
        <tr>
          <td colspan="6" style="background:rgba(5,9,18,0.65);">
            <div style="margin-bottom:8px;"><strong>State Diff:</strong>${diffsHtml}</div>
            <div style="margin-top:8px;"><strong>Entry SHA-256:</strong> <span class="mono">${esc(ev.entryHash)}</span></div>
            ${ev.redactedFields?.length ? `<div style="margin-top:6px;"><strong>Redacted PII Fields:</strong> <span class="mono">${esc(ev.redactedFields.join(', '))}</span></div>` : ''}
            <div style="margin-top:8px;"><pre class="code-pre">${esc(JSON.stringify(ev.metadata || {}, null, 2))}</pre></div>
          </td>
        </tr>`;
    }).join('');
  }

  async function loadPortal() {
    if (!portalToken) {
      $('portal-verify-banner').classList.add('tampered');
      $('portal-verify-pill').className = 'pill pill-tampered';
      $('portal-verify-pill').textContent = 'MISSING TOKEN';
      $('portal-verify-title').textContent = 'No signed customer portal token provided (?token=al_pt_...)';
      $('portal-events-tbody').innerHTML = '<tr><td colspan="6" class="empty-state">Generate a signed tenant portal link from the AuditLedger Operations Studio.</td></tr>';
      return;
    }

    try {
      const qs = new URLSearchParams();
      const q = $('portal-filter-q').value.trim();
      const sev = $('portal-filter-severity').value;
      const out = $('portal-filter-outcome').value;
      if (q) qs.set('q', q);
      if (sev) qs.set('severity', sev);
      if (out) qs.set('outcome', out);

      const data = await portalFetch(`/api/portal/events?${qs.toString()}`);
      $('portal-brand-title').textContent = data.tenant.brandingName || data.tenant.name;
      $('portal-tenant-sub').textContent = `Tenant: ${data.tenant.id} · Retention: ${data.tenant.retentionDays} days · Strict Single-Tenant Isolation`;
      if (data.tenant.brandingAccent) {
        $('portal-brand-mark').style.background = data.tenant.brandingAccent;
      }
      $('portal-session-exp').textContent = `Expires: ${fmtTime(data.session.expiresAt)}`;

      if (data.session.allowExport) {
        const encTok = encodeURIComponent(portalToken);
        $('portal-btn-csv').href = `/api/portal/export.csv?token=${encTok}`;
        $('portal-btn-ndjson').href = `/api/portal/export.ndjson?token=${encTok}`;
        $('portal-btn-cef').href = `/api/portal/export.ndjson?format=cef&token=${encTok}`;
        $('portal-btn-csv').classList.remove('hidden');
        $('portal-btn-ndjson').classList.remove('hidden');
        $('portal-btn-cef').classList.remove('hidden');
      }

      renderVerification(data.verification);
      currentEvents = data.events || [];
      $('portal-count-pill').textContent = `${data.total} event${data.total === 1 ? '' : 's'}`;
      renderEvents();
    } catch (err) {
      $('portal-verify-banner').classList.add('tampered');
      $('portal-verify-pill').className = 'pill pill-tampered';
      $('portal-verify-pill').textContent = 'ACCESS DENIED';
      $('portal-verify-title').textContent = err.message;
      $('portal-events-tbody').innerHTML = `<tr><td colspan="6" class="empty-state">${esc(err.message)}</td></tr>`;
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    $('portal-btn-search').addEventListener('click', loadPortal);
    $('portal-filter-q').addEventListener('keydown', (e) => { if (e.key === 'Enter') loadPortal(); });
    $('portal-filter-severity').addEventListener('change', loadPortal);
    $('portal-filter-outcome').addEventListener('change', loadPortal);

    $('portal-btn-verify').addEventListener('click', async () => {
      try {
        const v = await portalFetch('/api/portal/verify');
        renderVerification(v);
        showToast(v.valid ? `Chain verified (${v.checked} events intact)` : 'Tampering detected!', v.valid ? 'success' : 'error');
      } catch (err) {
        showToast(err.message, 'error');
      }
    });

    $('btn-close-portal-proof').addEventListener('click', () => $('modal-portal-proof').classList.remove('open'));
    $('modal-portal-proof').addEventListener('click', (e) => {
      if (e.target === $('modal-portal-proof')) $('modal-portal-proof').classList.remove('open');
    });

    $('portal-events-tbody').addEventListener('click', async (e) => {
      const detBtn = e.target.closest('button[data-toggle-detail]');
      if (detBtn) {
        const id = detBtn.dataset.toggleDetail;
        if (expandedIds.has(id)) expandedIds.delete(id);
        else expandedIds.add(id);
        renderEvents();
        return;
      }
      const proofBtn = e.target.closest('button[data-show-proof]');
      if (proofBtn) {
        try {
          const res = await portalFetch(`/api/portal/events/${encodeURIComponent(proofBtn.dataset.showProof)}/proof`);
          $('portal-proof-title').textContent = `Merkle Inclusion Proof — ${res.proof.eventId}`;
          $('portal-proof-status').innerHTML = res.verification.valid
            ? `<span class="pill pill-verified">PROOF VALID</span> <span class="mono field-hint">Root: ${esc(res.proof.merkleRoot)}</span>`
            : `<span class="pill pill-tampered">INVALID</span>`;
          $('portal-proof-json').textContent = JSON.stringify(res.proof, null, 2);
          $('modal-portal-proof').classList.add('open');
        } catch (err) {
          showToast(err.message, 'error');
        }
      }
    });

    loadPortal();
  });
})();
