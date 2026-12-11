'use strict';

(function () {
  const session = { token: '', pin: '', data: null };

  function $(id) {
    return document.getElementById(id);
  }

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function showToast(msg) {
    const el = $('toast');
    if (!el) return;
    el.textContent = msg;
    el.classList.add('show');
    setTimeout(() => el.classList.remove('show'), 3200);
  }

  function renderPortal(data) {
    session.data = data;
    $('portal-auth-card').classList.add('hidden');
    $('portal-content').classList.remove('hidden');

    const inc = data.incident;
    $('portal-header-card').innerHTML = `
      <h2>${esc(inc.referenceCode)} — ${esc(inc.title)}</h2>
      <div class="muted">${esc(data.workspaceName)} · Scoped Access: ${esc(data.portal.recipientName)} (${esc(data.portal.recipientOrg)}) · Scope: ${esc(data.portal.scope)}</div>
      <p class="mt-12">${esc(inc.summary || 'No narrative summary provided.')}</p>
      <div class="small muted">Status: <strong>${esc(inc.status)}</strong> · Risk: <strong>${esc(inc.assessment.riskTier)} (${inc.assessment.residualScore}/100)</strong> · Affected Subjects: <strong>${inc.affectedSubjects}</strong></div>
    `;

    $('portal-clocks-body').innerHTML = (inc.liveClocks || []).map((c) => `
      <tr>
        <td><strong>${esc(c.jurisdiction)}</strong></td>
        <td>${esc(c.authority)}</td>
        <td>${esc(c.primaryDueAt)}</td>
        <td><span class="pill">${esc(c.status)}</span></td>
      </tr>
    `).join('');

    $('portal-filings-body').innerHTML = (data.filings || []).length
      ? data.filings.map((f) => `
          <div class="small mt-12">
            <strong>${esc(f.jurisdiction)} (${esc(f.stage)})</strong> — ${esc(f.regulatorReferenceNo)}<br>
            <span class="muted">Filed: ${esc(f.filedAt)} · SLA: ${f.onTime ? 'ON TIME' : 'LATE'} · BFNR1: <code>${esc(f.fingerprint)}</code></span>
          </div>
        `).join('')
      : '<div class="muted small">No regulator filings submitted yet.</div>';

    $('portal-evidence-body').innerHTML = (data.evidenceManifest || []).length
      ? data.evidenceManifest.map((e) => `
          <div class="small mt-12">
            <strong>${esc(e.title)}</strong> (${esc(e.evidenceType)})<br>
            <span class="muted">SHA-256: <code>${esc(e.contentSha256.slice(0, 18))}...</code> · Hold: ${e.legalHold ? 'LOCKED' : 'RELEASED'} · BFFC1: <code>${esc(e.sealFingerprint || '')}</code></span>
          </div>
        `).join('')
      : '<div class="muted small">No custody artifacts attached.</div>';

    $('portal-notes-list').innerHTML = (inc.counselNotes || []).length
      ? inc.counselNotes.map((n) => `
          <div class="small mt-12"><strong>${esc(n.author)}</strong> (${esc(n.createdAt)}): ${esc(n.note)}</div>
        `).join('')
      : '<div class="muted small">No counsel notes submitted yet.</div>';
  }

  async function unlock() {
    $('portal-error').textContent = '';
    const token = $('portal-token-input').value.trim();
    const pin = $('portal-pin-input').value.trim();
    try {
      const res = await fetch('/api/portal/session', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token, pin })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.message || data.error || 'Authentication failed');
      session.token = token;
      session.pin = pin;
      renderPortal(data);
    } catch (err) {
      $('portal-error').textContent = err.message;
    }
  }

  async function boot() {
    const params = new URLSearchParams(window.location.search);
    if (params.get('token')) {
      $('portal-token-input').value = params.get('token');
    }

    $('btn-portal-unlock').addEventListener('click', unlock);

    $('btn-portal-demo').addEventListener('click', async () => {
      try {
        const res = await fetch('/api/demo/credentials');
        const demo = await res.json();
        if (demo && demo.counselPortal) {
          $('portal-token-input').value = demo.counselPortal.token || '';
          $('portal-pin-input').value = demo.counselPortal.pin || '';
          showToast('Demo counsel credentials filled');
        }
      } catch (err) {
        showToast(err.message);
      }
    });

    $('btn-portal-submit-note').addEventListener('click', async () => {
      try {
        const res = await fetch('/api/portal/review-note', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            token: session.token,
            pin: session.pin,
            note: $('portal-note-input').value.trim()
          })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.message || data.error);
        $('portal-note-input').value = '';
        showToast('Advisory note recorded');
        await unlock();
      } catch (err) {
        showToast(err.message);
      }
    });

    $('btn-portal-print-dossier').addEventListener('click', async () => {
      try {
        const res = await fetch('/api/portal/dossier.html', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token: session.token, pin: session.pin })
        });
        if (!res.ok) throw new Error('Unable to render dossier');
        const html = await res.text();
        const win = window.open('', '_blank');
        if (win) {
          win.document.open();
          win.document.write(html);
          win.document.close();
        }
      } catch (err) {
        showToast(err.message);
      }
    });
  }

  document.addEventListener('DOMContentLoaded', boot);
})();
