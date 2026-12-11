'use strict';

(function () {
  const scriptEl = document.currentScript;
  const baseUrl = (scriptEl && scriptEl.getAttribute('data-url')) || window.location.origin;

  const host = document.createElement('div');
  host.setAttribute('data-lienforge-widget', 'true');
  if (scriptEl && scriptEl.parentNode) {
    scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
  } else {
    document.body.appendChild(host);
  }

  const shadow = host.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent = [
    '.lf-card{font-family:system-ui,sans-serif;background:#0f172a;color:#f8fafc;border:1px solid #334155;border-radius:10px;padding:14px;max-width:360px}',
    '.lf-title{font-weight:700;font-size:14px;color:#f59e0b;margin-bottom:6px}',
    '.lf-meta{font-size:12px;color:#cbd5e1;margin-bottom:10px}',
    '.lf-row{display:flex;gap:6px}',
    '.lf-in{flex:1;background:#1e293b;color:#fff;border:1px solid #475569;border-radius:6px;padding:6px 8px;font-size:12px}',
    '.lf-btn{background:#f59e0b;color:#0f172a;border:none;border-radius:6px;padding:6px 10px;font-weight:600;font-size:12px;cursor:pointer}',
    '.lf-out{margin-top:8px;font-size:12px;color:#38bdf8}',
  ].join('');

  const card = document.createElement('div');
  card.className = 'lf-card';

  const title = document.createElement('div');
  title.className = 'lf-title';
  title.textContent = 'LienForge Title & Draw Clearance';

  const meta = document.createElement('div');
  meta.className = 'lf-meta';
  meta.textContent = 'Checking lien clearance posture...';

  const row = document.createElement('div');
  row.className = 'lf-row';

  const input = document.createElement('input');
  input.className = 'lf-in';
  input.placeholder = 'Project Code (e.g. PRJ-CA-2026-01)';

  const btn = document.createElement('button');
  btn.className = 'lf-btn';
  btn.type = 'button';
  btn.textContent = 'Check Draw';

  const out = document.createElement('div');
  out.className = 'lf-out';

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
      meta.textContent = `Status: ${d.status} | Projects: ${d.trackedProjects} | Certified Draws: ${d.certifiedDraws}`;
    })
    .catch(() => {
      meta.textContent = 'LienForge posture unavailable';
    });

  btn.addEventListener('click', () => {
    const code = input.value.trim();
    if (!code) return;
    fetch(`${baseUrl}/api/widget/project-check?projectCode=${encodeURIComponent(code)}&drawNumber=1`)
      .then((r) => r.json())
      .then((d) => {
        out.textContent = d.found
          ? `${d.projectCode} (${d.stateCode}) Draw #${d.drawNumber}: ${d.clearanceStatus} (${d.blockerCount} blockers)`
          : `Project ${code} not found`;
      })
      .catch(() => {
        out.textContent = 'Lookup failed';
      });
  });
})();
