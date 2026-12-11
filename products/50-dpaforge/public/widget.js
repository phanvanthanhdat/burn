'use strict';

(function () {
  const scriptEl = document.currentScript;
  const host = (scriptEl && scriptEl.getAttribute('data-host')) || window.location.origin;
  const targetId = scriptEl && scriptEl.getAttribute('data-target');

  const mount = targetId ? document.getElementById(targetId) : document.createElement('div');
  if (!targetId && scriptEl && scriptEl.parentNode) {
    scriptEl.parentNode.insertBefore(mount, scriptEl.nextSibling);
  }
  if (!mount) return;

  const shadow = mount.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent = [
    '.dpa-badge{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;display:inline-flex;align-items:center;gap:10px;padding:10px 14px;border-radius:10px;background:#0f172a;color:#f8fafc;border:1px solid #334155;font-size:12px;line-height:1.35;box-shadow:0 4px 12px rgba(0,0,0,0.2);}',
    '.dot{width:10px;height:10px;border-radius:50%;background:#10b981;flex-shrink:0;}',
    '.title{font-weight:700;font-size:13px;}',
    '.meta{color:#94a3b8;font-size:11px;}',
    'a{color:#818cf8;text-decoration:none;font-weight:600;}'
  ].join('');
  shadow.appendChild(style);

  const box = document.createElement('div');
  box.className = 'dpa-badge';
  box.textContent = 'Loading DPAForge Privacy Trust Badge...';
  shadow.appendChild(box);

  fetch(`${host.replace(/\/$/, '')}/public/widget-data`)
    .then((r) => r.json())
    .then((d) => {
      box.textContent = '';
      const dot = document.createElement('span');
      dot.className = 'dot';
      const body = document.createElement('div');
      const title = document.createElement('div');
      title.className = 'title';
      title.textContent = `${d.processorLegalName || 'Verified Processor'} · DPA Readiness ${d.readinessScore}/100 (${d.readinessGrade})`;
      const meta = document.createElement('div');
      meta.className = 'meta';
      meta.textContent = `${d.activeSubprocessors} Subprocessors · ${d.defaultNoticeDays}d GDPR Art. 28(2) Notice · ${(d.frameworks || []).join(', ')}`;
      const link = document.createElement('a');
      link.href = `${host.replace(/\/$/, '')}/public/subprocessors.json`;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      link.textContent = 'Live Subprocessor Registry ->';
      body.appendChild(title);
      body.appendChild(meta);
      body.appendChild(link);
      box.appendChild(dot);
      box.appendChild(body);
    })
    .catch(() => {
      box.textContent = 'DPAForge Privacy Badge unavailable.';
    });
})();
