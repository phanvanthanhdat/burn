(function () {
  'use strict';

  var cfg = window.__AFFILIATEFORGE_CONFIG__ || {};
  var scriptEl = document.currentScript;
  var origin = '';
  try {
    origin = scriptEl && scriptEl.src ? new URL(scriptEl.src).origin : window.location.origin;
  } catch (e) {
    origin = window.location.origin;
  }

  var STORAGE_KEY = 'af_referral_token';
  var CODE_KEY = 'af_partner_code';

  function getCookie(name) {
    var m = document.cookie.match(new RegExp('(?:^|; )' + name + '=([^;]*)'));
    return m ? decodeURIComponent(m[1]) : null;
  }

  function setCookie(name, val, maxAgeSec) {
    document.cookie =
      name + '=' + encodeURIComponent(val) + '; path=/; max-age=' + String(maxAgeSec || 5184000) + '; SameSite=Lax';
  }

  function readReferral() {
    var token = getCookie('af_ref');
    if (!token) {
      try {
        token = window.localStorage.getItem(STORAGE_KEY);
      } catch (e) {
        token = null;
      }
    }
    var code = null;
    try {
      code = window.localStorage.getItem(CODE_KEY);
    } catch (e) {
      code = null;
    }
    return { referralToken: token, partnerCode: code, programId: cfg.programId || null };
  }

  function trackFromQuery() {
    var params = new URLSearchParams(window.location.search || '');
    var code = params.get('via') || params.get('ref') || params.get('aff');
    if (!code) return;

    var payload = {
      code: code,
      programId: cfg.programId || undefined,
      subId: params.get('subid') || params.get('subId') || undefined,
      utmSource: params.get('utm_source') || undefined,
      utmMedium: params.get('utm_medium') || undefined,
      utmCampaign: params.get('utm_campaign') || undefined,
      landingUrl: window.location.href,
      referrerUrl: document.referrer || undefined
    };

    fetch(origin + '/api/track/click', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    })
      .then(function (r) { return r.json(); })
      .then(function (data) {
        if (data && data.ok && data.referralToken) {
          setCookie('af_ref', data.referralToken, data.cookieMaxAgeSec);
          try {
            window.localStorage.setItem(STORAGE_KEY, data.referralToken);
            window.localStorage.setItem(CODE_KEY, code);
          } catch (e) {
            // ignore storage quota errors
          }
        }
      })
      .catch(function () {});
  }

  function attributeLead(opts) {
    var ref = readReferral();
    var body = Object.assign(
      {
        programId: cfg.programId || undefined,
        referralToken: ref.referralToken || undefined,
        partnerCode: !ref.referralToken ? (ref.partnerCode || undefined) : undefined
      },
      opts || {}
    );
    return fetch(origin + '/api/track/lead', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    }).then(function (r) { return r.json(); });
  }

  window.AffiliateForge = {
    version: '1.0.0',
    config: cfg,
    getReferral: readReferral,
    attributeLead: attributeLead,
    trackClick: trackFromQuery
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', trackFromQuery);
  } else {
    trackFromQuery();
  }
})();
