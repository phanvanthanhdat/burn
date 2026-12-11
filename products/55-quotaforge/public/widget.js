'use strict';

(function () {
  const scriptEl = document.currentScript;
  if (!scriptEl) return;
  const server = (scriptEl.getAttribute('data-server') || '').replace(/\/+$/, '');
  const tenantId = scriptEl.getAttribute('data-tenant') || '';
  if (!server || !tenantId) return;

  const host = document.createElement('div');
  scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent = [
    ':host { display: inline-block; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }',
    '.qf-card { background: #0f172a; color: #f8fafc; border: 1px solid #334155; border-radius: 10px; padding: 12px 14px; min-width: 240px; font-size: 12px; }',
    '.qf-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; font-weight: 600; }',
    '.qf-plan { color: #34d399; font-size: 11px; text-transform: uppercase; }',
    '.qf-row { margin-top: 6px; }',
    '.qf-row-top { display: flex; justify-content: space-between; color: #cbd5e1; margin-bottom: 3px; }',
    '.qf-bar { height: 5px; background: #1e293b; border-radius: 99px; overflow: hidden; }',
    '.qf-fill { height: 100%; background: #10b981; }',
    '.qf-fill.warn { background: #f59e0b; }',
    '.qf-fill.danger { background: #ef4444; }',
  ].join('\n');
  shadow.appendChild(style);

  const card = document.createElement('div');
  card.className = 'qf-card';
  card.textContent = 'Loading plan usage...';
  shadow.appendChild(card);

  fetch(`${server}/api/public/widget/${encodeURIComponent(tenantId)}`)
    .then((r) => r.json())
    .then((data) => {
      while (card.firstChild) card.removeChild(card.firstChild);
      const head = document.createElement('div');
      head.className = 'qf-head';
      const comp = document.createElement('span');
      comp.textContent = data.companyName || tenantId;
      const plan = document.createElement('span');
      plan.className = 'qf-plan';
      plan.textContent = data.planName || 'Plan';
      head.append(comp, plan);
      card.appendChild(head);

      for (const m of data.meters || []) {
        const row = document.createElement('div');
        row.className = 'qf-row';
        const top = document.createElement('div');
        top.className = 'qf-row-top';
        const nm = document.createElement('span');
        nm.textContent = m.featureName;
        const val = document.createElement('span');
        val.textContent = m.unlimited ? `${m.used} / ∞` : `${m.used} / ${m.limit}`;
        top.append(nm, val);
        const bar = document.createElement('div');
        bar.className = 'qf-bar';
        const fill = document.createElement('div');
        const pct = Math.min(100, Number(m.utilizationPct || 0));
        fill.className = `qf-fill${pct >= 95 ? ' danger' : pct >= 80 ? ' warn' : ''}`;
        fill.style.width = `${pct}%`;
        bar.appendChild(fill);
        row.append(top, bar);
        card.appendChild(row);
      }
    })
    .catch(() => {
      card.textContent = 'QuotaForge widget unavailable';
    });
})();
