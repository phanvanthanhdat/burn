(() => {
  'use strict';

  const scriptEl = document.currentScript || document.querySelector('script[data-surveyforge-base]');
  const baseUrl = (scriptEl && scriptEl.getAttribute('data-surveyforge-base')) || window.location.origin;
  const surveySlug = (scriptEl && scriptEl.getAttribute('data-survey-slug')) || undefined;
  const userId = (scriptEl && scriptEl.getAttribute('data-user-id')) || `anon_${Math.random().toString(16).slice(2, 10)}`;
  const plan = (scriptEl && scriptEl.getAttribute('data-plan')) || 'enterprise';
  const daysSinceSignup = Number((scriptEl && scriptEl.getAttribute('data-days-since-signup')) || 30);

  async function initWidget() {
    let elig;
    try {
      const res = await fetch(`${baseUrl}/api/public/eligibility`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          respondentKey: userId,
          surveySlug,
          pageUrl: window.location.pathname,
          traits: { plan, daysSinceSignup }
        })
      });
      elig = await res.json();
    } catch {
      return;
    }

    if (!elig || !elig.eligible || !elig.survey) return;
    renderShadowWidget(elig.survey);
  }

  function renderShadowWidget(survey) {
    const host = document.createElement('div');
    host.id = 'surveyforge-widget-host';
    document.body.appendChild(host);
    const shadow = host.attachShadow({ mode: 'open' });

    const accent = survey.branding?.accentColor || '#6366f1';
    const pos = survey.branding?.position === 'bottom-left' ? 'left:20px;' : 'right:20px;';
    const answers = {};

    shadow.innerHTML = `
      <style>
        .sf-card {
          position: fixed; bottom: 20px; ${pos} width: 340px; max-width: calc(100vw - 32px);
          background: #121933; color: #eef2ff; border: 1px solid #263259; border-radius: 14px;
          padding: 16px; box-shadow: 0 14px 36px rgba(0,0,0,.45); z-index: 2147483640;
          font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; font-size: 13px;
        }
        .sf-head { display:flex; justify-content:space-between; align-items:center; margin-bottom:8px; }
        .sf-title { font-weight:700; font-size:14px; margin:0; }
        .sf-close { background:none; border:none; color:#94a3b8; cursor:pointer; font-size:16px; }
        .sf-scale { display:flex; gap:4px; flex-wrap:wrap; margin:10px 0; }
        .sf-num { flex:1; min-width:24px; height:30px; border-radius:6px; border:1px solid #2e3b68; background:#192244; color:#eef2ff; cursor:pointer; font-weight:600; }
        .sf-num.active { background:${accent}; border-color:${accent}; color:#fff; }
        textarea { width:100%; box-sizing:border-box; background:#0b1020; border:1px solid #263259; color:#eef2ff; border-radius:8px; padding:8px; margin-top:8px; font-family:inherit; }
        .sf-submit { margin-top:10px; width:100%; background:${accent}; color:#fff; border:none; border-radius:8px; padding:9px; font-weight:600; cursor:pointer; }
      </style>
      <div class="sf-card">
        <div class="sf-head">
          <p class="sf-title"></p>
          <button class="sf-close" title="Dismiss">&times;</button>
        </div>
        <div class="sf-body"></div>
        <button class="sf-submit">Send Feedback</button>
      </div>
    `;

    shadow.querySelector('.sf-title').textContent = survey.title;
    const bodyEl = shadow.querySelector('.sf-body');
    const primaryQ = survey.questions[0];

    if (primaryQ && (primaryQ.type === 'nps_scale' || primaryQ.type === 'rating_5' || primaryQ.type === 'rating_7')) {
      const p = document.createElement('div');
      p.textContent = primaryQ.prompt;
      bodyEl.appendChild(p);
      const row = document.createElement('div');
      row.className = 'sf-scale';
      const min = primaryQ.type === 'nps_scale' ? 0 : 1;
      const max = primaryQ.type === 'nps_scale' ? 10 : (primaryQ.type === 'rating_5' ? 5 : 7);
      for (let i = min; i <= max; i++) {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = 'sf-num';
        b.textContent = String(i);
        b.addEventListener('click', () => {
          answers[primaryQ.id] = i;
          row.querySelectorAll('.sf-num').forEach((n) => n.classList.remove('active'));
          b.classList.add('active');
        });
        row.appendChild(b);
      }
      bodyEl.appendChild(row);
    }

    const commentQ = survey.questions.find((q) => q.type === 'text');
    let textarea = null;
    if (commentQ) {
      textarea = document.createElement('textarea');
      textarea.rows = 2;
      textarea.placeholder = commentQ.placeholder || 'Optional comment...';
      bodyEl.appendChild(textarea);
    }

    shadow.querySelector('.sf-close').addEventListener('click', async () => {
      try {
        await fetch(`${baseUrl}/api/public/dismiss`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ surveyId: survey.id, respondentKey: userId })
        });
      } catch { /* ignore */ }
      host.remove();
    });

    shadow.querySelector('.sf-submit').addEventListener('click', async () => {
      if (commentQ && textarea && textarea.value.trim()) {
        answers[commentQ.id] = textarea.value.trim();
      }
      const res = await fetch(`${baseUrl}/api/public/responses`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          surveyId: survey.id,
          channel: 'in_app',
          respondent: { userId },
          account: { plan },
          answers
        })
      });
      if (res.ok) {
        bodyEl.textContent = survey.branding?.thankYouMessage || 'Thank you for your feedback!';
        shadow.querySelector('.sf-submit').remove();
        setTimeout(() => host.remove(), 2400);
      }
    });
  }

  window.SurveyForgeWidget = { init: initWidget };
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initWidget);
  } else {
    initWidget();
  }
})();
