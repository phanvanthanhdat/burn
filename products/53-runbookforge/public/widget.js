(function runbookForgeWidget() {
  'use strict';

  const scriptEl = document.currentScript;
  const serverBase = (scriptEl && scriptEl.getAttribute('data-server')) || window.location.origin;
  const hostEl = document.createElement('div');
  hostEl.className = 'runbookforge-readiness-widget';

  if (scriptEl && scriptEl.parentNode) {
    scriptEl.parentNode.insertBefore(hostEl, scriptEl.nextSibling);
  } else {
    document.body.appendChild(hostEl);
  }

  const shadow = hostEl.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent = [
    ':host { display: inline-block; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }',
    '.badge-box { display: flex; align-items: center; gap: 10px; background: #0f172a; color: #f8fafc; border: 1px solid #334155; border-radius: 10px; padding: 10px 14px; font-size: 12px; }',
    '.grade { display: inline-flex; align-items: center; justify-content: center; width: 32px; height: 32px; border-radius: 8px; font-weight: 700; font-size: 15px; background: #10b981; color: #052e16; }',
    '.grade.warn { background: #f59e0b; color: #451a03; }',
    '.grade.bad { background: #ef4444; color: #fff; }',
    '.meta { display: flex; flex-direction: column; gap: 2px; }',
    '.title { font-weight: 700; font-size: 13px; }',
    '.sub { color: #94a3b8; font-size: 11px; }',
  ].join('\n');
  shadow.appendChild(style);

  const box = document.createElement('div');
  box.className = 'badge-box';
  const gradeEl = document.createElement('div');
  gradeEl.className = 'grade';
  gradeEl.textContent = '...';
  const meta = document.createElement('div');
  meta.className = 'meta';
  const titleEl = document.createElement('div');
  titleEl.className = 'title';
  titleEl.textContent = 'RunbookForge Incident Readiness';
  const subEl = document.createElement('div');
  subEl.className = 'sub';
  subEl.textContent = 'Verifying operational readiness...';

  meta.appendChild(titleEl);
  meta.appendChild(subEl);
  box.appendChild(gradeEl);
  box.appendChild(meta);
  shadow.appendChild(box);

  fetch(`${serverBase.replace(/\/+$/, '')}/api/public/readiness`)
    .then((res) => res.json())
    .then((data) => {
      const score = Number(data.readinessScore || 0);
      gradeEl.textContent = data.grade || 'A';
      if (score < 70) gradeEl.classList.add('bad');
      else if (score < 85) gradeEl.classList.add('warn');
      titleEl.textContent = `${data.organizationName || 'RunbookForge'} — Score ${score}/100`;
      subEl.textContent = `${data.freshPct || 0}% Fresh Runbooks | ${data.completedExecutionsCount || 0} Signed Executions | Audit ${
        data.auditChainValid ? 'Verified' : 'Unverified'
      }`;
    })
    .catch(() => {
      gradeEl.textContent = '!';
      gradeEl.classList.add('warn');
      subEl.textContent = 'Readiness telemetry temporarily unavailable';
    });
})();
