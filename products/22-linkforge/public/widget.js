// LinkForge 1-Line Embeddable Attribution & Dynamic QR Widget
(function () {
  var BASE_URL = __LINKFORGE_BASE_URL__;
  var WORKSPACE_ID = __LINKFORGE_WORKSPACE_ID__;
  var WORKSPACE_NAME = __LINKFORGE_WORKSPACE_NAME__;
  var BRAND_COLOR = __LINKFORGE_BRAND_COLOR__;
  var STORAGE_KEY = 'linkforge_clk_' + WORKSPACE_ID;

  function captureClickToken() {
    try {
      var params = new URLSearchParams(window.location.search);
      var tok = params.get('lf_clk') || params.get('clickToken');
      if (tok) {
        window.localStorage.setItem(STORAGE_KEY, tok);
        return tok;
      }
      return window.localStorage.getItem(STORAGE_KEY);
    } catch (e) {
      return null;
    }
  }

  function trackConversion(opts) {
    var payload = opts || {};
    var token = payload.clickToken || captureClickToken();
    var body = {
      clickToken: token || undefined,
      clickId: payload.clickId || undefined,
      linkId: payload.linkId || undefined,
      eventName: payload.eventName || 'conversion',
      valueCents: Number(payload.valueCents || 0),
      currency: payload.currency || 'USD',
      orderId: payload.orderId || undefined,
      metadata: payload.metadata || { page: window.location.href }
    };
    if (token) {
      return fetch(BASE_URL + '/api/conversions', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
        keepalive: true
      }).then(function (r) { return r.json(); });
    }
    // Fallback to zero-CORS 1x1 transparent GIF pixel (relies on HttpOnly lf_clk cookie)
    var qs = new URLSearchParams({
      event: body.eventName,
      value: String(body.valueCents),
      currency: body.currency
    });
    if (body.orderId) qs.set('orderId', body.orderId);
    if (body.clickId) qs.set('clickId', body.clickId);
    var img = new Image(1, 1);
    img.src = BASE_URL + '/px/conv.gif?' + qs.toString();
    return Promise.resolve({ pixelFired: true });
  }

  function mountQrBadges() {
    var nodes = document.querySelectorAll('[data-linkforge-qr]');
    for (var i = 0; i < nodes.length; i++) {
      var el = nodes[i];
      var slug = el.getAttribute('data-linkforge-qr');
      if (!slug || el.getAttribute('data-lf-mounted') === '1') continue;
      el.setAttribute('data-lf-mounted', '1');
      var size = el.getAttribute('data-size') || '180';
      var label = el.getAttribute('data-label') || '';
      var qs = new URLSearchParams({ size: size });
      if (label) qs.set('label', label);
      var img = document.createElement('img');
      img.src = BASE_URL + '/qr/' + encodeURIComponent(slug) + '.svg?' + qs.toString();
      img.alt = 'QR Code for ' + slug;
      img.width = Number(size) || 180;
      img.style.borderRadius = '10px';
      img.style.border = '1px solid ' + BRAND_COLOR + '33';
      el.appendChild(img);
    }
  }

  captureClickToken();
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', mountQrBadges);
  } else {
    mountQrBadges();
  }

  window.LinkForge = {
    workspaceId: WORKSPACE_ID,
    workspaceName: WORKSPACE_NAME,
    baseUrl: BASE_URL,
    trackConversion: trackConversion,
    mountQrBadges: mountQrBadges
  };
})();
