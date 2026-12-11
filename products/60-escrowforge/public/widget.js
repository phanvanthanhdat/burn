'use strict';

(function initEscrowForgeWidget() {
  if (typeof document === 'undefined' || typeof window === 'undefined') return;
  const current = document.currentScript;
  const srcUrl = current && current.src ? new URL(current.src, window.location.href) : new URL(window.location.href);
  const origin = srcUrl.origin;
  const slugMatch = srcUrl.pathname.match(/^\/widget\/([a-z0-9-_]+)\.js$/i);
  const slug = (current && current.getAttribute('data-slug')) || (slugMatch ? slugMatch[1] : '');

  const host = document.createElement('div');
  host.setAttribute('data-escrowforge-badge', 'true');
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent = [
    ':host { display: inline-block; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }',
    '.ef-pill { display: inline-flex; align-items: center; gap: 8px; padding: 7px 12px; border-radius: 999px; background: #0f172a; color: #f8fafc; border: 1px solid #334155; font-size: 12px; line-height: 1.2; }',
    '.ef-dot { width: 8px; height: 8px; border-radius: 50%; background: #10b981; }',
    '.ef-dot.warn { background: #f59e0b; }',
    '.ef-dot.block { background: #ef4444; }',
    '.ef-meta { color: #94a3b8; font-size: 11px; }',
  ].join('\n');

  const pill = document.createElement('div');
  pill.className = 'ef-pill';
  const dot = document.createElement('span');
  dot.className = 'ef-dot';
  const label = document.createElement('span');
  label.textContent = 'EscrowForge Continuity: Loading…';
  const meta = document.createElement('span');
  meta.className = 'ef-meta';
  pill.appendChild(dot);
  pill.appendChild(label);
  pill.appendChild(meta);

  shadow.appendChild(style);
  shadow.appendChild(pill);

  if (current && current.parentNode) {
    current.parentNode.insertBefore(host, current.nextSibling);
  } else if (document.body) {
    document.body.appendChild(host);
  }

  const query = slug ? `?slug=${encodeURIComponent(slug)}` : '';
  fetch(`${origin}/api/public/summary${query}`)
    .then((r) => r.json())
    .then((data) => {
      if (data.verdict === 'BLOCK') dot.className = 'ef-dot block';
      else if (data.verdict === 'WARN') dot.className = 'ef-dot warn';
      else dot.className = 'ef-dot';
      label.textContent = `Source Escrow Verified (${data.readinessScore ?? 0}/100)`;
      meta.textContent = data.latestVerifiedTag
        ? `${data.latestVerifiedTag} · ${data.latestVerifiedLevel || 'L1'}`
        : 'Ed25519 Protected';
    })
    .catch(() => {
      dot.className = 'ef-dot warn';
      label.textContent = 'EscrowForge Continuity Unavailable';
    });
})();
