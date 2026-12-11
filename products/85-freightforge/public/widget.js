'use strict';

(function () {
  const scriptEl = document.currentScript;
  const baseUrl = (scriptEl && scriptEl.getAttribute('data-url')) || window.location.origin;

  const host = document.createElement('div');
  host.setAttribute('data-freightforge-widget', 'true');
  if (scriptEl && scriptEl.parentNode) {
    scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
  } else {
    document.body.appendChild(host);
  }

  const shadow = host.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent = [
    '.ff-card{font-family:system-ui,sans-serif;background:#0f172a;color:#f8fafc;border:1px solid #334155;border-radius:10px;padding:14px;max-width:380px}',
    '.ff-title{font-weight:700;font-size:14px;color:#38bdf8;margin-bottom:6px}',
    '.ff-meta{font-size:12px;color:#cbd5e1;margin-bottom:10px}',
    '.ff-row{display:flex;gap:6px}',
    '.ff-in{flex:1;background:#1e293b;color:#fff;border:1px solid #475569;border-radius:6px;padding:6px 8px;font-size:12px}',
    '.ff-btn{background:#0ea5e9;color:#0f172a;border:none;border-radius:6px;padding:6px 10px;font-weight:600;font-size:12px;cursor:pointer}',
    '.ff-out{margin-top:8px;font-size:12px;color:#86efac}',
  ].join('');

  const card = document.createElement('div');
  card.className = 'ff-card';

  const title = document.createElement('div');
  title.className = 'ff-title';
  title.textContent = 'FreightForge AP Release & Recovery Gate';

  const meta = document.createElement('div');
  meta.className = 'ff-meta';
  meta.textContent = 'Checking freight audit recovery posture...';

  const row = document.createElement('div');
  row.className = 'ff-row';

  const input = document.createElement('input');
  input.className = 'ff-in';
  input.placeholder = 'Invoice # (e.g. INV-XPO-2026-5510)';

  const btn = document.createElement('button');
  btn.className = 'ff-btn';
  btn.type = 'button';
  btn.textContent = 'Check AP Gate';

  const out = document.createElement('div');
  out.className = 'ff-out';

  row.appendChild(input);
  row.appendChild(btn);
  card.appendChild(title);
  card.appendChild(meta);
  card.appendChild(row);
  card.appendChild(out);
  shadow.appendChild(style);
  shadow.appendChild(card);

  fetch(`${baseUrl}/api/widget/posture`)
    .then((r) => r.json())
    .then((d) => {
      const over = ((d.totalOverchargeCents || 0) / 100).toFixed(2);
      meta.textContent = `Status: ${d.status} | Audited: ${d.auditedInvoices} | Overcharges Caught: $${over}`;
    })
    .catch(() => {
      meta.textContent = 'FreightForge posture unavailable';
    });

  btn.addEventListener('click', () => {
    const num = input.value.trim();
    if (!num) return;
    fetch(`${baseUrl}/api/widget/invoice-check?invoiceNumber=${encodeURIComponent(num)}`)
      .then((r) => r.json())
      .then((d) => {
        out.textContent = d.found
          ? `${d.invoiceNumber} (${d.scac}): ${d.decision} | Overcharge: $${((d.overchargeCents || 0) / 100).toFixed(2)} (${d.blockerCount} blockers)`
          : `Invoice ${num} not found`;
      })
      .catch(() => {
        out.textContent = 'Lookup failed';
      });
  });
})();
