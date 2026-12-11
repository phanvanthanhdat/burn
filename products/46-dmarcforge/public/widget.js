'use strict';

(function initDmarcForgeWidget() {
  const script = document.currentScript;
  if (!script) return;
  const domain = script.getAttribute('data-domain') || '';
  const apiBase = (script.getAttribute('data-api') || window.location.origin).replace(/\/$/, '');
  if (!domain) return;

  const host = document.createElement('div');
  script.parentNode.insertBefore(host, script.nextSibling);
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent = [
    ':host { display: inline-block; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }',
    '.badge-wrap { display: inline-flex; align-items: center; gap: 10px; background: #0f172a; color: #e2e8f0; border: 1px solid #38bdf8; border-radius: 999px; padding: 6px 14px; font-size: 12px; }',
    '.grade { font-weight: 700; color: #22c55e; }',
    '.grade.warn { color: #f59e0b; }',
    '.grade.bad { color: #ef4444; }',
    '.meta { color: #94a3b8; }'
  ].join('\n');

  const wrap = document.createElement('div');
  wrap.className = 'badge-wrap';
  wrap.textContent = `Checking DMARC trust for ${domain}...`;
  shadow.append(style, wrap);

  fetch(`${apiBase}/api/v1/public/badge/${encodeURIComponent(domain)}`)
    .then((r) => r.json())
    .then((data) => {
      wrap.textContent = '';
      if (data.error) {
        wrap.textContent = `DMARCForge: ${data.error}`;
        return;
      }
      const gradeEl = document.createElement('span');
      gradeEl.className = data.score >= 88 ? 'grade' : data.score >= 70 ? 'grade warn' : 'grade bad';
      gradeEl.textContent = `DMARC ${data.grade} (${data.score}/100)`;

      const metaEl = document.createElement('span');
      metaEl.className = 'meta';
      metaEl.textContent = `${data.domain} • p=${data.dmarcPolicy} • SPF ${data.spfStatus}`;

      wrap.append(gradeEl, metaEl);
    })
    .catch(() => {
      wrap.textContent = `DMARCForge: Unable to verify ${domain}`;
    });
})();
