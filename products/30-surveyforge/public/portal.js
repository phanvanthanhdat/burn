(() => {
  'use strict';

  const params = new URLSearchParams(window.location.search);
  const surveySlug = params.get('survey');
  const inviteToken = params.get('invite');
  const portalToken = params.get('token');

  const ctx = {
    mode: portalToken ? 'summary' : 'survey',
    survey: null,
    answers: {},
    unlockToken: null,
    lastResponseId: null
  };

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function showError(msg) {
    document.getElementById('portalErrorCard').classList.remove('hidden');
    document.getElementById('portalErrorText').textContent = msg;
  }

  function evalShowIf(rule, answers) {
    if (!rule) return true;
    const val = answers[rule.field];
    if (val === undefined || val === null) return false;
    if (rule.op === 'lte') return Number(val) <= Number(rule.value);
    if (rule.op === 'gte') return Number(val) >= Number(rule.value);
    if (rule.op === 'eq') return String(val) === String(rule.value);
    if (rule.op === 'in') {
      const arr = Array.isArray(rule.value) ? rule.value : [rule.value];
      return arr.map(String).includes(String(val));
    }
    return true;
  }

  function renderSurveyQuestions() {
    const body = document.getElementById('surveyFormBody');
    const qs = ctx.survey.questions || [];
    body.innerHTML = qs.map((q) => {
      if (!evalShowIf(q.showIf, ctx.answers)) return '';
      let control = '';
      if (q.type === 'nps_scale' || q.type === 'rating_5' || q.type === 'rating_7') {
        const min = q.type === 'nps_scale' ? 0 : 1;
        const max = q.type === 'nps_scale' ? 10 : (q.type === 'rating_5' ? 5 : 7);
        const btns = [];
        for (let n = min; n <= max; n++) {
          const sel = ctx.answers[q.id] === n ? 'selected' : '';
          btns.push(`<button type="button" class="scale-btn ${sel}" data-qid="${esc(q.id)}" data-val="${n}">${n}</button>`);
        }
        control = `<div class="scale-row">${btns.join('')}</div>`;
      } else if (q.type === 'single_choice') {
        const opts = (q.options || []).map((o) => `
          <option value="${esc(o.value)}" ${ctx.answers[q.id] === o.value ? 'selected' : ''}>${esc(o.label)}</option>`).join('');
        control = `<select data-qid="${esc(q.id)}"><option value="">-- Select --</option>${opts}</select>`;
      } else {
        control = `<textarea rows="3" data-qid="${esc(q.id)}" placeholder="${esc(q.placeholder || '')}">${esc(ctx.answers[q.id] || '')}</textarea>`;
      }
      return `<div class="field" style="margin-bottom:16px;"><label style="font-size:14px; color:var(--text); font-weight:600;">${esc(q.prompt)}${q.required ? ' *' : ''}</label>${control}</div>`;
    }).join('');
  }

  async function loadSurveyMode() {
    const slug = surveySlug || 'nps-q4-enterprise';
    const headers = {};
    if (ctx.unlockToken) headers['X-Survey-Unlock'] = ctx.unlockToken;
    const qs = inviteToken ? `?invite=${encodeURIComponent(inviteToken)}` : '';
    const res = await fetch(`/api/public/surveys/${encodeURIComponent(slug)}${qs}`, { headers });
    const data = await res.json();
    if (!res.ok) return showError(data.error || 'Failed to load survey');

    if (data.locked) {
      document.getElementById('pinGateCard').classList.remove('hidden');
      document.getElementById('portalSub').textContent = data.survey.title;
      return;
    }

    document.getElementById('pinGateCard').classList.add('hidden');
    ctx.survey = data.survey;
    document.getElementById('surveyModeCard').classList.remove('hidden');
    document.getElementById('surveyTitle').textContent = data.survey.title;
    document.getElementById('surveyDesc').textContent = data.survey.description || '';
    renderSurveyQuestions();
  }

  async function loadSummaryMode() {
    const headers = {};
    if (ctx.unlockToken) headers['X-Portal-Unlock'] = ctx.unlockToken;
    const res = await fetch(`/api/portal/summary?token=${encodeURIComponent(portalToken)}`, { headers });
    const data = await res.json();
    if (!res.ok) return showError(data.error || 'Failed to load feedback portal');

    if (data.locked) {
      document.getElementById('pinGateCard').classList.remove('hidden');
      document.getElementById('portalSub').textContent = data.portal.label;
      return;
    }

    document.getElementById('pinGateCard').classList.add('hidden');
    document.getElementById('summaryModeWrap').classList.remove('hidden');
    document.getElementById('portalBrand').textContent = data.portal.workspaceName;
    document.getElementById('portalSub').textContent = data.portal.label;

    const a = data.analytics;
    document.getElementById('portalKpis').innerHTML = [
      { label: 'NPS Score', val: a.nps.npsScore ?? 'N/A', sub: `${a.nps.totalResponses} responses` },
      { label: 'CSAT %', val: a.csat.csatPct !== null ? `${a.csat.csatPct}%` : 'N/A', sub: `Avg ${a.csat.avgScore ?? '-'}/5` },
      { label: 'CES Avg', val: a.ces.avgScore ?? 'N/A', sub: `${a.ces.lowEffortPct ?? 0}% low effort` },
      { label: 'Avg Sentiment', val: a.sentiment.avgScore, sub: `${a.totalResponses} total submissions` }
    ].map((k) => `<div class="card kpi-card"><div class="kpi-label">${esc(k.label)}</div><div class="kpi-value">${esc(k.val)}</div><div class="kpi-sub">${esc(k.sub)}</div></div>`).join('');

    document.getElementById('portalThemesBody').innerHTML = a.themeDrivers.map((t) => `
      <tr>
        <td><strong>${esc(t.label)}</strong></td>
        <td>${t.mentions}</td>
        <td>${t.positiveMentions}</td>
        <td>${t.negativeMentions}</td>
        <td>${t.avgSentiment}</td>
      </tr>`).join('') || '<tr><td colspan="5">No theme trends yet.</td></tr>';

    document.getElementById('portalTestimonials').innerHTML = (data.testimonials || []).map((q) => `
      <div style="border-left:3px solid var(--accent); padding:8px 14px; margin-bottom:10px; background:var(--surface-2); border-radius:6px;">
        <div>"${esc(q.comment)}"</div>
        <small style="color:var(--muted);">${esc(q.role)} · ${esc(q.plan)} plan · Score: ${q.primaryScore ?? '-'}</small>
      </div>`).join('') || '<p style="color:var(--muted);">No approved highlights published yet.</p>';

    if (data.latestAttestation) {
      document.getElementById('portalCertBox').textContent = `Cert ID: ${data.latestAttestation.certId}\nPeriod: ${data.latestAttestation.periodLabel}\nEd25519 KID: ${data.latestAttestation.kid}\nToken: ${data.latestAttestation.token}`;
    } else {
      document.getElementById('portalCertCard').classList.add('hidden');
    }
  }

  // Event wiring
  document.getElementById('surveyFormBody').addEventListener('click', (e) => {
    const btn = e.target.closest('button.scale-btn');
    if (!btn) return;
    ctx.answers[btn.dataset.qid] = Number(btn.dataset.val);
    renderSurveyQuestions();
  });

  document.getElementById('surveyFormBody').addEventListener('input', (e) => {
    const el = e.target.closest('[data-qid]');
    if (!el || el.tagName === 'BUTTON') return;
    ctx.answers[el.dataset.qid] = el.value;
    if (el.tagName === 'SELECT') renderSurveyQuestions();
  });

  document.getElementById('unlockPinBtn').addEventListener('click', async () => {
    const pin = document.getElementById('pinInput').value.trim();
    const errEl = document.getElementById('pinError');
    errEl.textContent = '';
    const url = ctx.mode === 'summary'
      ? `/api/portal/unlock?token=${encodeURIComponent(portalToken)}`
      : `/api/public/surveys/${encodeURIComponent(surveySlug || 'nps-q4-enterprise')}/unlock`;
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pin })
    });
    const data = await res.json();
    if (!res.ok) {
      errEl.textContent = data.error || 'Invalid PIN';
      return;
    }
    ctx.unlockToken = data.unlockToken;
    if (ctx.mode === 'summary') loadSummaryMode();
    else loadSurveyMode();
  });

  document.getElementById('submitSurveyBtn').addEventListener('click', async () => {
    const status = document.getElementById('surveySubmitStatus');
    status.textContent = 'Submitting...';
    const headers = { 'Content-Type': 'application/json' };
    if (ctx.unlockToken) headers['X-Survey-Unlock'] = ctx.unlockToken;
    const res = await fetch('/api/public/responses', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        surveySlug: ctx.survey.slug,
        inviteToken: inviteToken || undefined,
        channel: inviteToken ? 'email_invite' : 'portal_link',
        answers: ctx.answers
      })
    });
    const data = await res.json();
    if (!res.ok) {
      status.textContent = `Error: ${data.error}`;
      return;
    }
    ctx.lastResponseId = data.responseId;
    status.textContent = data.thankYouMessage || 'Thank you for your feedback!';
    document.getElementById('submitSurveyBtn').disabled = true;

    if (data.saveOffer) {
      document.getElementById('saveOfferCard').classList.remove('hidden');
      document.getElementById('saveOfferHeadline').textContent = data.saveOffer.headline;
      document.getElementById('saveOfferDesc').textContent = data.saveOffer.description;
      document.getElementById('acceptOfferBtn').textContent = data.saveOffer.ctaLabel || 'Accept Retention Offer';
    }
  });

  document.getElementById('acceptOfferBtn').addEventListener('click', async () => {
    if (!ctx.lastResponseId) return;
    const res = await fetch(`/api/public/responses/${encodeURIComponent(ctx.lastResponseId)}/accept-offer`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}'
    });
    if (res.ok) {
      document.getElementById('acceptOfferBtn').textContent = 'Retention Offer Applied!';
      document.getElementById('acceptOfferBtn').disabled = true;
    }
  });

  document.getElementById('portalPrintBtn').addEventListener('click', () => {
    window.open(`/api/portal/report.html?token=${encodeURIComponent(portalToken)}`, '_blank');
  });

  if (ctx.mode === 'summary') loadSummaryMode();
  else loadSurveyMode();
})();
