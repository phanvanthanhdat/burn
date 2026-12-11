(function () {
  if (typeof window === 'undefined' || window.__TICKETFORGE_WIDGET_MOUNTED__) return;
  window.__TICKETFORGE_WIDGET_MOUNTED__ = true;

  var cfg = window.__TICKETFORGE_WIDGET_CONFIG__ || {
    apiBase: '',
    workspaceKey: '',
    workspaceName: 'Support',
    accentColor: '#6366f1',
    portalTitle: 'Help & Support'
  };

  var host = document.createElement('div');
  host.id = 'ticketforge-widget-root';
  document.body.appendChild(host);
  var shadow = host.attachShadow({ mode: 'open' });

  shadow.innerHTML =
    '<style>' +
    ':host{all:initial;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;}' +
    '.tf-btn{position:fixed;bottom:20px;right:20px;z-index:99999;background:' + cfg.accentColor + ';color:#fff;border:0;border-radius:999px;padding:12px 18px;font-weight:700;cursor:pointer;box-shadow:0 8px 24px rgba(0,0,0,.3);}' +
    '.tf-panel{position:fixed;bottom:76px;right:20px;width:360px;max-width:calc(100vw - 32px);background:#0f172a;color:#e2e8f0;border:1px solid rgba(148,163,184,.25);border-radius:14px;padding:16px;z-index:99999;display:none;box-shadow:0 18px 48px rgba(0,0,0,.45);}' +
    '.tf-panel.open{display:block;}' +
    'h3{margin:0 0 8px;font-size:15px;}' +
    'input,textarea{width:100%;box-sizing:border-box;background:#1e293b;color:#f8fafc;border:1px solid rgba(148,163,184,.25);border-radius:8px;padding:8px;margin-bottom:8px;font-size:13px;}' +
    '.tf-submit{width:100%;background:' + cfg.accentColor + ';color:#fff;border:0;border-radius:8px;padding:9px;font-weight:700;cursor:pointer;}' +
    '.tf-kb{max-height:140px;overflow-y:auto;margin-bottom:10px;}' +
    '.tf-art{background:#1e293b;padding:8px;border-radius:8px;margin-bottom:6px;font-size:12px;}' +
    '.tf-deflect{margin-top:4px;background:transparent;color:#34d399;border:1px solid #34d399;border-radius:6px;padding:3px 8px;font-size:11px;cursor:pointer;}' +
    '.tf-status{font-size:12px;color:#a5b4fc;margin-top:8px;}' +
    '</style>' +
    '<button class="tf-btn" id="tf-toggle">Help &amp; Support</button>' +
    '<div class="tf-panel" id="tf-panel">' +
    '<h3>' + cfg.portalTitle + '</h3>' +
    '<input id="tf-kb-q" placeholder="Search Help Center before opening a ticket..." />' +
    '<div class="tf-kb" id="tf-kb-results"></div>' +
    '<form id="tf-form">' +
    '<input name="customerName" placeholder="Your Name" required />' +
    '<input name="customerEmail" type="email" placeholder="Work Email" required />' +
    '<input name="subject" placeholder="Subject" required />' +
    '<textarea name="body" rows="3" placeholder="How can we help?" required></textarea>' +
    '<button class="tf-submit" type="submit">Send Support Request</button>' +
    '</form>' +
    '<div class="tf-status" id="tf-status"></div>' +
    '</div>';

  var panel = shadow.getElementById('tf-panel');
  var statusEl = shadow.getElementById('tf-status');
  var kbResults = shadow.getElementById('tf-kb-results');

  shadow.getElementById('tf-toggle').addEventListener('click', function () {
    panel.classList.toggle('open');
  });

  function searchKb(q) {
    fetch(cfg.apiBase + '/api/public/kb/search?q=' + encodeURIComponent(q), {
      headers: { 'X-API-Key': cfg.workspaceKey }
    })
      .then(function (r) { return r.json(); })
      .then(function (data) {
        kbResults.innerHTML = '';
        (data.results || []).slice(0, 3).forEach(function (art) {
          var div = document.createElement('div');
          div.className = 'tf-art';
          var title = document.createElement('strong');
          title.textContent = art.title;
          var exc = document.createElement('div');
          exc.textContent = art.excerpt;
          var btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'tf-deflect';
          btn.textContent = 'This solved my question';
          btn.addEventListener('click', function () {
            fetch(cfg.apiBase + '/api/public/kb/' + encodeURIComponent(art.id) + '/deflect', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json', 'X-API-Key': cfg.workspaceKey },
              body: JSON.stringify({ helpful: true })
            }).then(function () {
              statusEl.textContent = 'Glad that helped! Ticket deflected.';
            });
          });
          div.appendChild(title);
          div.appendChild(exc);
          div.appendChild(btn);
          kbResults.appendChild(div);
        });
      })
      .catch(function () {});
  }

  shadow.getElementById('tf-kb-q').addEventListener('input', function (ev) {
    searchKb(ev.target.value);
  });

  shadow.getElementById('tf-form').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var fd = new FormData(ev.target);
    var payload = {
      customerName: fd.get('customerName'),
      customerEmail: fd.get('customerEmail'),
      subject: fd.get('subject'),
      body: fd.get('body'),
      channel: 'widget'
    };
    fetch(cfg.apiBase + '/api/public/tickets', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': cfg.workspaceKey },
      body: JSON.stringify(payload)
    })
      .then(function (r) { return r.json(); })
      .then(function (res) {
        if (res.ticket) {
          statusEl.textContent = 'Ticket ' + res.ticket.number + ' created! Track at ' + cfg.apiBase + res.portalUrl;
          ev.target.reset();
        } else {
          statusEl.textContent = res.error || 'Could not submit ticket.';
        }
      })
      .catch(function (err) {
        statusEl.textContent = err.message;
      });
  });
})();
