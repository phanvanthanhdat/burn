'use strict';

(function () {
  let portalToken = null;

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (k === 'className') node.className = v;
        else node.setAttribute(k, v);
      }
    }
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function setStatus(msg) {
    const s = document.getElementById('portalStatus');
    if (s) s.textContent = msg;
  }

  async function loadPortalView() {
    const res = await fetch('/api/portal/view', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || data.code || 'Portal session invalid');
    }
    const p = data.portal;
    document.getElementById('unlockSection').classList.add('hidden');
    document.getElementById('portalWorkspace').classList.remove('hidden');
    document.getElementById('portalCompanyName').textContent = `${p.legalName} — KYB Checklist`;
    document.getElementById('portalCompanyMeta').textContent =
      `Jurisdiction: ${p.incorporationCountry} | Status: ${p.onboardingStatus} | Beneficial Owners Declared: ${p.uboComplianceChecklist.beneficialOwnersDeclared}`;

    const tbody = document.getElementById('portalChecklistTbody');
    const rows = p.requiredDocuments.map((d) => {
      const tr = el('tr');
      tr.appendChild(el('td', { className: 'mono' }, d.docType));
      tr.appendChild(el('td', null, d.label));
      const pill = el('span', {
        className: d.status === 'VERIFIED' ? 'pill pill-ok' : d.status === 'MISSING' ? 'pill pill-warn' : 'pill pill-info',
      }, d.status);
      const stTd = el('td');
      stTd.appendChild(pill);
      tr.appendChild(stTd);
      tr.appendChild(el('td', { className: 'mono' }, d.uploadedAt ? d.uploadedAt.slice(0, 19) : '-'));
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  document.addEventListener('DOMContentLoaded', () => {
    const params = new URLSearchParams(window.location.search);
    const inviteParam = params.get('invite');
    if (inviteParam) {
      document.getElementById('inviteIdInput').value = inviteParam;
    }

    document.getElementById('portalUnlockForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const inviteId = document.getElementById('inviteIdInput').value.trim();
        const pin = document.getElementById('pinInput').value.trim();
        const res = await fetch('/api/portal/unlock', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ inviteId, pin }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || data.code || 'Unlock failed');
        portalToken = data.token;
        setStatus('Portal unlocked. Zero-leakage encrypted session active.');
        await loadPortalView();
      } catch (err) {
        setStatus(`Unlock error: ${err.message}`);
      }
    });

    document.getElementById('portalUploadForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await fetch('/api/portal/documents', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${portalToken}`,
          },
          body: JSON.stringify({
            docType: document.getElementById('uploadDocType').value,
            title: document.getElementById('uploadTitle').value,
            content: document.getElementById('uploadContent').value,
          }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || data.code || 'Upload failed');
        setStatus(`Encrypted document submitted (${data.document.id}). Pending compliance review.`);
        ev.target.reset();
        await loadPortalView();
      } catch (err) {
        setStatus(`Upload error: ${err.message}`);
      }
    });
  });
})();
