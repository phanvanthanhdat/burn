(function runbookForgePortal() {
  'use strict';

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function showNotice(msg, type) {
    const box = document.getElementById('portalNotice');
    box.textContent = msg;
    box.className = `status-banner ${type || ''}`;
  }

  function detectSlugFromPath() {
    const match = window.location.pathname.match(/^\/portal\/([a-z0-9-]+)$/i);
    return match ? match[1] : 'vanguard-soc2-audit';
  }

  function renderSummary(data) {
    document.getElementById('portalSubtitle').textContent =
      `${data.portal.title} — Prepared for ${data.portal.recipientOrg} (${data.organizationName})`;
    document.getElementById('portalGateCard').classList.add('hidden');
    document.getElementById('portalContent').classList.remove('hidden');

    const kpiRoot = document.getElementById('portalKpis');
    clearNode(kpiRoot);
    const items = [
      { label: 'Scoped Services', val: (data.services || []).length },
      { label: 'Published Runbooks', val: (data.runbooks || []).length },
      { label: 'Signed Executions', val: (data.executions || []).length },
      { label: 'Audit Chain', val: data.auditChain && data.auditChain.valid ? 'VERIFIED' : 'INVALID' },
    ];
    items.forEach((k) => {
      const card = el('div', 'card kpi-card');
      card.appendChild(el('div', 'kpi-label', k.label));
      card.appendChild(el('div', 'kpi-value', k.val));
      kpiRoot.appendChild(card);
    });

    const rbBody = document.getElementById('portalRunbooksBody');
    clearNode(rbBody);
    (data.runbooks || []).forEach((r) => {
      const tr = el('tr');
      tr.appendChild(el('td', null, `${r.title} (${r.slug})`));
      tr.appendChild(el('td', null, r.serviceName));
      tr.appendChild(el('td', 'mono', `v${r.currentVersion} | ${(r.currentVersionSha256 || '').slice(0, 12)}`));
      tr.appendChild(el('td', 'mono', `${r.safetyScore}/100`));
      tr.appendChild(el('td', 'mono', r.lastVerifiedAt ? r.lastVerifiedAt.slice(0, 10) : 'N/A'));
      rbBody.appendChild(tr);
    });

    const execBody = document.getElementById('portalExecutionsBody');
    clearNode(execBody);
    (data.executions || []).forEach((e) => {
      const tr = el('tr');
      tr.appendChild(el('td', 'mono', e.incidentId));
      tr.appendChild(el('td', null, `${e.runbookSlug} v${e.runbookVersion}`));
      tr.appendChild(el('td', null, e.environment));
      tr.appendChild(el('td', 'mono', e.status));
      tr.appendChild(el('td', 'mono', `${e.totalDurationSec}s`));
      tr.appendChild(el('td', 'mono', e.certificateId || 'pending'));
      execBody.appendChild(tr);
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    const slugInput = document.getElementById('portalSlugInput');
    slugInput.value = detectSlugFromPath();

    document.getElementById('portalPinForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const slug = slugInput.value.trim();
      const pin = document.getElementById('portalPinInput').value.trim();
      try {
        const authRes = await fetch(`/api/portal/${encodeURIComponent(slug)}/verify`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ pin }),
        });
        const authData = await authRes.json();
        if (!authRes.ok) {
          showNotice(authData.error || 'Authentication failed', 'error');
          return;
        }
        const sumRes = await fetch(`/api/portal/${encodeURIComponent(slug)}/summary`, {
          headers: { Authorization: `Bearer ${authData.token}` },
        });
        const sumData = await sumRes.json();
        if (!sumRes.ok) {
          showNotice(sumData.error || 'Unable to load portal summary', 'error');
          return;
        }
        showNotice('Zero-leakage scoped session verified.', 'success');
        renderSummary(sumData);
      } catch (err) {
        showNotice(`Connection error: ${err.message}`, 'error');
      }
    });
  });
})();
