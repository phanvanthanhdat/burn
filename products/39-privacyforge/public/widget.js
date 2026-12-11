(function () {
  'use strict';

  var slug = window.__PRIVACYFORGE_ORG_SLUG__ || 'cloudpulse-tech';
  var scriptEl = document.currentScript;
  var baseUrl = '';
  if (scriptEl && scriptEl.src) {
    try {
      var u = new URL(scriptEl.src);
      baseUrl = u.origin;
    } catch (e) {
      baseUrl = '';
    }
  }

  function mountWidget(data) {
    var host = document.createElement('div');
    host.setAttribute('data-privacyforge-widget', slug);
    var shadow = host.attachShadow({ mode: 'open' });

    var style = document.createElement('style');
    style.textContent = [
      '.pf-badge { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; display: inline-flex; align-items: center; gap: 10px; background: #0f172a; color: #f8fafc; border: 1px solid #0891b2; border-radius: 10px; padding: 10px 14px; font-size: 12px; box-shadow: 0 4px 14px rgba(0,0,0,0.25); }',
      '.pf-score { background: #10b981; color: #052e16; font-weight: 700; padding: 4px 8px; border-radius: 6px; font-size: 13px; }',
      '.pf-meta { display: flex; flex-direction: column; gap: 2px; }',
      '.pf-title { font-weight: 600; color: #f8fafc; }',
      '.pf-sub { color: #94a3b8; font-size: 11px; }'
    ].join('\n');

    var card = document.createElement('div');
    card.className = 'pf-badge';

    var score = document.createElement('span');
    score.className = 'pf-score';
    score.textContent = String(data.privacyScore) + ' (' + String(data.grade) + ')';

    var meta = document.createElement('div');
    meta.className = 'pf-meta';

    var title = document.createElement('div');
    title.className = 'pf-title';
    title.textContent = String(data.orgName) + ' — GDPR Art. 30 Verified';

    var sub = document.createElement('div');
    sub.className = 'pf-sub';
    sub.textContent = String(data.totalRopaActivities) + ' RoPA Records · DPIA ' + String(data.dpiaCoveragePct) + '% · Purge SLA ' + String(data.retentionSlaPct) + '%';

    meta.appendChild(title);
    meta.appendChild(sub);
    card.appendChild(score);
    card.appendChild(meta);
    shadow.appendChild(style);
    shadow.appendChild(card);

    if (scriptEl && scriptEl.parentNode) {
      scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
    } else if (document.body) {
      document.body.appendChild(host);
    }
  }

  fetch(baseUrl + '/api/public/posture/' + encodeURIComponent(slug))
    .then(function (r) { return r.json(); })
    .then(function (data) {
      if (data && data.orgSlug) mountWidget(data);
    })
    .catch(function () {
      // fail silently on host page
    });
})();
