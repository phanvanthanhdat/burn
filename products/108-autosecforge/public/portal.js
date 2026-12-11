'use strict';

(function () {
  let portalToken = null;

  function el(tag, text, className) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (className) node.className = className;
    return node;
  }

  function setStatus(msg) {
    const node = document.getElementById('portalStatus');
    if (node) node.textContent = msg;
  }

  async function portalApi(method, path, body) {
    const opts = { method, headers: {} };
    if (portalToken) opts.headers['X-Portal-Token'] = portalToken;
    if (body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(path, opts);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  async function loadSession() {
    const session = await portalApi('GET', '/api/portal/session');
    document.getElementById('sessionPanel').hidden = false;
    document.getElementById('inquiryPanel').hidden = false;
    document.getElementById('partnerHeading').textContent = `${session.partnerName} (${session.partnerRole})`;

    const tbody = document.getElementById('portalProgramsTbody');
    tbody.replaceChildren(
      ...(session.programs || []).map((p) => {
        const tr = el('tr');
        const tdBundle = el('td');
        const link = el('a', 'Download JSON');
        link.href = `/api/portal/programs/${encodeURIComponent(p.id)}/bundle?token=${encodeURIComponent(portalToken)}`;
        link.target = '_blank';
        tdBundle.append(link);
        tr.append(
          el('td', p.name),
          el('td', `${p.eMark} | ${p.rxswin}`),
          el('td', p.csmsCertified ? 'CERTIFIED (ASCS1)' : 'PENDING'),
          el('td', p.gate.decision),
          tdBundle
        );
        return tr;
      })
    );

    const sel = document.getElementById('inquiryProgramSelect');
    sel.replaceChildren(
      ...(session.programs || []).map((p) => {
        const opt = el('option', p.name);
        opt.value = p.id;
        return opt;
      })
    );

    const inqList = document.getElementById('inquiriesList');
    inqList.replaceChildren(
      ...(session.inquiries || []).map((inq) =>
        el('div', `[${inq.createdAt}] ${inq.subject}: ${inq.message}`, 'status-banner')
      )
    );
  }

  document.addEventListener('DOMContentLoaded', () => {
    document.getElementById('portalLoginBtn').addEventListener('click', async () => {
      try {
        const auth = await portalApi('POST', '/api/portal/auth', {
          inviteId: document.getElementById('inviteIdInput').value.trim(),
          pin: document.getElementById('pinInput').value.trim(),
        });
        portalToken = auth.token;
        setStatus(`Authenticated as ${auth.partnerName}. Scoped to ${auth.programIds.length} vehicle program(s).`);
        await loadSession();
      } catch (err) {
        setStatus(`Auth failed: ${err.message}`);
      }
    });

    document.getElementById('downloadTaraCsvBtn').addEventListener('click', () => {
      if (!portalToken) return;
      window.open(`/api/portal/exports/tara.csv?token=${encodeURIComponent(portalToken)}`, '_blank');
    });

    document.getElementById('submitInquiryBtn').addEventListener('click', async () => {
      try {
        await portalApi('POST', '/api/portal/inquiries', {
          programId: document.getElementById('inquiryProgramSelect').value,
          subject: document.getElementById('inquirySubject').value,
          message: document.getElementById('inquiryMessage').value,
        });
        setStatus('Technical inquiry submitted.');
        await loadSession();
      } catch (err) {
        setStatus(`Error: ${err.message}`);
      }
    });
  });
})();
