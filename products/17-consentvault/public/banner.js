/* ConsentVault Embeddable Zero-Dependency Script-Blocking Banner Widget v1.0 */
(function () {
  'use strict';
  if (typeof window === 'undefined' || typeof document === 'undefined') return;

  var boot = window.__CONSENTVAULT_BOOT__ || {};
  var BASE_URL = String(boot.baseUrl || '').replace(/\/$/, '');
  var SITE_KEY = boot.siteKey || '';
  var STORAGE_KEY = 'cv_consent_v1_' + SITE_KEY;
  var SUBJECT_KEY = 'cv_subject_v1_' + SITE_KEY;

  function getOrCreateSubjectId() {
    try {
      var existing = localStorage.getItem(SUBJECT_KEY);
      if (existing) return existing;
      var id = 'anon_' + Math.random().toString(36).slice(2, 10) + Date.now().toString(36);
      localStorage.setItem(SUBJECT_KEY, id);
      return id;
    } catch (_) {
      return 'anon_' + Date.now().toString(36);
    }
  }

  function isGpcEnabled() {
    return Boolean(window.navigator && window.navigator.globalPrivacyControl === true);
  }

  function escapeText(str) {
    var div = document.createElement('div');
    div.textContent = String(str || '');
    return div.innerHTML;
  }

  function applyGoogleConsentModeV2(gcm) {
    if (!gcm) return;
    if (typeof window.gtag === 'function') {
      window.gtag('consent', 'update', gcm);
    } else {
      window.dataLayer = window.dataLayer || [];
      window.dataLayer.push(['consent', 'update', gcm]);
    }
  }

  // Activate <script type="text/plain" data-cv-category="analytics"> nodes once permitted
  function activatePermittedScripts(categories) {
    var nodes = document.querySelectorAll('script[type="text/plain"][data-cv-category]');
    for (var i = 0; i < nodes.length; i++) {
      var node = nodes[i];
      var cat = node.getAttribute('data-cv-category');
      if (!cat || !categories[cat]) continue;
      if (node.getAttribute('data-cv-activated') === '1') continue;
      node.setAttribute('data-cv-activated', '1');
      var live = document.createElement('script');
      live.type = 'text/javascript';
      if (node.src) {
        live.src = node.src;
        live.async = true;
      } else {
        live.textContent = node.textContent;
      }
      node.parentNode.insertBefore(live, node.nextSibling);
    }
  }

  var state = {
    config: null,
    categories: { necessary: true },
    receipt: null,
    bannerEl: null
  };

  function persistLocal(receipt) {
    state.receipt = receipt;
    state.categories = receipt.categories || { necessary: true };
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify({
        receiptId: receipt.receiptId,
        policyVersion: receipt.policyVersion,
        categories: state.categories,
        recordedAt: receipt.recordedAt
      }));
    } catch (_) {
      // ignore storage quota errors
    }
    applyGoogleConsentModeV2(receipt.googleConsentModeV2);
    activatePermittedScripts(state.categories);
    window.dispatchEvent(new CustomEvent('consentvault:updated', { detail: receipt }));
  }

  function removeBanner() {
    if (state.bannerEl && state.bannerEl.parentNode) {
      state.bannerEl.parentNode.removeChild(state.bannerEl);
      state.bannerEl = null;
    }
  }

  function submitConsent(action, categories) {
    var subjectId = getOrCreateSubjectId();
    return fetch(BASE_URL + '/api/widget/' + encodeURIComponent(SITE_KEY) + '/consent', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        subjectId: subjectId,
        action: action,
        categories: categories || {},
        gpcActive: isGpcEnabled(),
        source: isGpcEnabled() && action === 'custom' ? 'gpc_signal' : 'banner'
      })
    })
      .then(function (r) { return r.json(); })
      .then(function (data) {
        if (data && data.receipt) {
          persistLocal(data.receipt);
          removeBanner();
        }
        return data;
      });
  }

  function renderBanner(cfg, forceCustomize) {
    removeBanner();
    var theme = (cfg.site && cfg.site.bannerTheme) || {};
    var policy = cfg.policy || { title: 'Privacy Preferences', summary: '', categories: [] };
    var bg = theme.backgroundColor || '#0f172a';
    var fg = theme.textColor || '#f8fafc';
    var accent = theme.primaryColor || '#2563eb';
    var isVi = theme.locale === 'vi';

    var box = document.createElement('div');
    box.id = 'consentvault-banner';
    box.setAttribute('role', 'dialog');
    box.setAttribute('aria-label', policy.title);
    box.style.cssText = 'position:fixed;bottom:16px;left:16px;right:16px;max-width:680px;margin:0 auto;z-index:2147483647;' +
      'background:' + bg + ';color:' + fg + ';border:1px solid rgba(255,255,255,0.16);border-radius:14px;padding:18px 20px;' +
      'font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;box-shadow:0 18px 42px rgba(0,0,0,0.45);';

    var gpcBadge = isGpcEnabled()
      ? '<div style="font-size:12px;margin-bottom:8px;padding:5px 9px;border-radius:6px;background:rgba(16,185,129,0.2);color:#6ee7b7;">Global Privacy Control (GPC) Signal Detected &amp; Honored</div>'
      : '';

    var catsHtml = '';
    var cats = policy.categories || [];
    for (var i = 0; i < cats.length; i++) {
      var c = cats[i];
      var checked = c.required || Boolean(state.categories[c.key]);
      catsHtml += '<label style="display:flex;align-items:flex-start;gap:10px;padding:7px 0;border-top:1px solid rgba(255,255,255,0.08);cursor:pointer;">' +
        '<input type="checkbox" data-cv-cat="' + escapeText(c.key) + '"' + (checked ? ' checked' : '') + (c.required ? ' disabled' : '') + ' style="margin-top:3px;">' +
        '<span><strong style="font-size:13px;">' + escapeText(c.name) + '</strong>' + (c.required ? ' <small style="opacity:0.7;">(Required)</small>' : '') +
        '<br><small style="opacity:0.78;font-size:12px;">' + escapeText(c.description) + '</small></span></label>';
    }

    box.innerHTML =
      gpcBadge +
      '<div style="font-weight:700;font-size:15px;margin-bottom:6px;">' + escapeText(policy.title) + '</div>' +
      '<div style="font-size:13px;opacity:0.88;margin-bottom:12px;line-height:1.45;">' + escapeText(policy.summary) + '</div>' +
      '<div id="cv-prefs-panel" style="display:' + (forceCustomize ? 'block' : 'none') + ';margin-bottom:12px;">' + catsHtml + '</div>' +
      '<div style="display:flex;flex-wrap:wrap;gap:8px;justify-content:flex-end;">' +
        '<button type="button" id="cv-btn-customize" style="padding:8px 14px;border-radius:8px;border:1px solid rgba(255,255,255,0.25);background:transparent;color:' + fg + ';cursor:pointer;font-size:13px;">' + (isVi ? 'Tùy chỉnh' : 'Customize') + '</button>' +
        '<button type="button" id="cv-btn-reject" style="padding:8px 14px;border-radius:8px;border:1px solid rgba(255,255,255,0.25);background:rgba(255,255,255,0.08);color:' + fg + ';cursor:pointer;font-size:13px;font-weight:600;">' + (isVi ? 'Từ chối không thiết yếu' : 'Reject Non-Essential') + '</button>' +
        '<button type="button" id="cv-btn-accept" style="padding:8px 14px;border-radius:8px;border:none;background:' + accent + ';color:#fff;cursor:pointer;font-size:13px;font-weight:600;">' + (isVi ? 'Chấp nhận tất cả' : 'Accept All') + '</button>' +
        '<button type="button" id="cv-btn-save" style="display:' + (forceCustomize ? 'inline-block' : 'none') + ';padding:8px 14px;border-radius:8px;border:none;background:#10b981;color:#fff;cursor:pointer;font-size:13px;font-weight:600;">' + (isVi ? 'Lưu lựa chọn' : 'Save Preferences') + '</button>' +
      '</div>';

    document.body.appendChild(box);
    state.bannerEl = box;

    box.querySelector('#cv-btn-customize').onclick = function () {
      var panel = box.querySelector('#cv-prefs-panel');
      var saveBtn = box.querySelector('#cv-btn-save');
      var show = panel.style.display === 'none';
      panel.style.display = show ? 'block' : 'none';
      saveBtn.style.display = show ? 'inline-block' : 'none';
    };
    box.querySelector('#cv-btn-reject').onclick = function () {
      submitConsent('reject_all', {});
    };
    box.querySelector('#cv-btn-accept').onclick = function () {
      submitConsent('accept_all', {});
    };
    box.querySelector('#cv-btn-save').onclick = function () {
      var chosen = {};
      var inputs = box.querySelectorAll('input[data-cv-cat]');
      for (var j = 0; j < inputs.length; j++) {
        chosen[inputs[j].getAttribute('data-cv-cat')] = Boolean(inputs[j].checked);
      }
      submitConsent('custom', chosen);
    };
  }

  function init() {
    if (!BASE_URL || !SITE_KEY) return;
    var subjectId = getOrCreateSubjectId();
    var gpcQuery = isGpcEnabled() ? '&gpc=1' : '';
    fetch(BASE_URL + '/api/widget/' + encodeURIComponent(SITE_KEY) + '/config?subjectId=' + encodeURIComponent(subjectId) + gpcQuery)
      .then(function (r) { return r.json(); })
      .then(function (cfg) {
        state.config = cfg;
        if (cfg && cfg.evaluation) {
          state.categories = cfg.evaluation.effectiveCategories || { necessary: true };
          applyGoogleConsentModeV2(cfg.evaluation.googleConsentModeV2);
          activatePermittedScripts(state.categories);
          if (cfg.evaluation.shouldPrompt) {
            renderBanner(cfg, false);
          }
        }
      })
      .catch(function () {
        // fail closed: keep optional scripts blocked
      });
  }

  window.ConsentVault = {
    getConsent: function () { return Object.assign({}, state.categories); },
    hasConsent: function (category) { return Boolean(state.categories[category]); },
    openPreferences: function () { if (state.config) renderBanner(state.config, true); },
    withdraw: function () { return submitConsent('withdraw_all', {}); }
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
