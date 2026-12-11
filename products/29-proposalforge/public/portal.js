(function () {
  'use strict';

  const params = new URLSearchParams(window.location.search);
  const state = {
    token: params.get('token') || '',
    unlockToken: '',
    proposal: null,
    sectionEnteredAt: Date.now()
  };

  function esc(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function fmtMoney(cents, currency = 'USD') {
    const sym = currency === 'EUR' ? '€' : currency === 'GBP' ? '£' : '$';
    const num = Number(cents || 0) / 100;
    return `${num < 0 ? '-' : ''}${sym}${Math.abs(num).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  }

  function toast(msg, isErr = false) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.style.borderColor = isErr ? '#f43f5e' : '#10b981';
    el.classList.add('show');
    clearTimeout(toast._t);
    toast._t = setTimeout(() => el.classList.remove('show'), 3600);
  }

  function dealHeaders(extra = {}) {
    const h = { 'X-Deal-Token': state.token, ...extra };
    if (state.unlockToken) h['X-Deal-Unlock'] = state.unlockToken;
    return h;
  }

  async function portalApi(url, opts = {}) {
    const res = await fetch(url, {
      method: opts.method || 'GET',
      headers: dealHeaders(opts.body ? { 'Content-Type': 'application/json' } : {}),
      body: opts.body ? JSON.stringify(opts.body) : undefined
    });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { json = null; }
    if (!res.ok) throw new Error((json && json.error) || `HTTP ${res.status}`);
    return json;
  }

  function sendTelemetry(eventType, sectionId, sectionTitle, durationMs = 0) {
    if (!state.proposal) return;
    fetch('/api/portal/telemetry', {
      method: 'POST',
      headers: dealHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ eventType, sectionId, sectionTitle, durationMs })
    }).catch(() => {});
  }

  function renderProposal() {
    const p = state.proposal;
    if (!p) return;
    document.getElementById('portalLoading').style.display = 'none';
    document.getElementById('pinGateSection').style.display = 'none';
    document.getElementById('dealRoomMain').style.display = 'block';

    document.getElementById('drWorkspaceBadge').textContent = `${p.workspace.name} • ${p.number} (v${p.version})`;
    document.getElementById('drTitle').textContent = p.title;
    document.getElementById('drMetaLine').textContent =
      `Prepared for ${p.clientCompany} (${p.clientName}) • Account Owner: ${p.ownerName} • Valid until ${String(p.validUntil || '').slice(0, 10)}`;
    document.getElementById('drStatusPill').innerHTML = `<span class="pill pill-${esc(p.status)}">${esc(p.status)}</span>`;

    // Acceptance Certificate Banner
    const certWrap = document.getElementById('drCertificateBanner');
    if (p.acceptance && p.acceptance.certificate) {
      certWrap.style.display = 'block';
      certWrap.innerHTML = `
        <div class="alert-box alert-ok">
          <strong>✓ Proposal Accepted &amp; Cryptographically Sealed (Ed25519)</strong><br/>
          Signed by <strong>${esc(p.acceptance.signerName)}</strong> (${esc(p.acceptance.signerEmail)}) on ${esc(p.acceptance.acceptedAt)} • PO: ${esc(p.acceptance.poNumber || 'N/A')}<br/>
          Certificate ID: <span class="mono">${esc(p.acceptance.certificate.claims.certId)}</span> (Key: <span class="mono">${esc(p.acceptance.certificate.kid)}</span>)
        </div>`;
    } else if (p.status === 'declined' && p.decline) {
      certWrap.style.display = 'block';
      certWrap.innerHTML = `<div class="alert-box alert-warn">Proposal declined by ${esc(p.decline.declinedBy)}: ${esc(p.decline.reason)}</div>`;
    } else {
      certWrap.style.display = 'none';
    }

    // Sections
    document.getElementById('drSectionsWrap').innerHTML = (p.sections || [])
      .map(
        (s) => `
      <section class="card" data-section-id="${esc(s.id)}" data-section-title="${esc(s.title)}">
        <div class="card-header"><h2>${esc(s.title)}</h2></div>
        <div style="color:#cbd5e1;white-space:pre-line;line-height:1.6;">${esc(s.body)}</div>
      </section>`
      )
      .join('');

    const interactive = ['sent', 'viewed'].includes(p.status);
    const pricing = p.pricing;
    const active = pricing.active;

    // Pricing Options Grid
    const optGrid = document.getElementById('drOptionsGrid');
    optGrid.innerHTML = (pricing.options || [])
      .map((opt) => {
        const isSel = opt.optionId === pricing.selectedOptionId;
        return `<div class="option-card ${isSel ? 'selected' : ''}" data-select-opt="${esc(opt.optionId)}">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
            <strong>${esc(opt.name)}</strong>
            ${opt.badge ? `<span class="pill pill-accepted">${esc(opt.badge)}</span>` : ''}
          </div>
          <div class="muted" style="margin-bottom:10px;">${esc(opt.summary)}</div>
          <div style="font-size:22px;font-weight:800;">${fmtMoney(opt.grandTotalTcvCents, p.currency)}</div>
          <div class="muted">${fmtMoney(opt.mrrCents, p.currency)}/mo • ${opt.contractTermMonths} mo term</div>
        </div>`;
      })
      .join('');

    if (interactive) {
      optGrid.querySelectorAll('[data-select-opt]').forEach((card) =>
        card.addEventListener('click', async () => {
          const optId = card.getAttribute('data-select-opt');
          if (optId === p.pricing.selectedOptionId) return;
          try {
            const res = await portalApi('/api/portal/selection', {
              method: 'POST',
              body: { selectedOptionId: optId }
            });
            state.proposal = res.proposal;
            renderProposal();
            toast('Updated selected package tier.');
          } catch (err) {
            toast(err.message, true);
          }
        })
      );
    }

    // Line Items Table
    const liWrap = document.getElementById('drLineItemsWrap');
    liWrap.innerHTML = `<table><thead><tr>
      <th>Include</th>
      <th>Item &amp; Scope</th>
      <th>Billing</th>
      <th class="num">Qty</th>
      <th class="num">Unit Price</th>
      <th class="num">Discount</th>
      <th class="num">Contract Total</th>
    </tr></thead><tbody>${(active ? active.items : [])
      .map((li) => {
        const checkHtml = li.optional
          ? `<input type="checkbox" style="width:auto;" data-toggle-li="${esc(li.id)}" ${li.selected ? 'checked' : ''} ${interactive ? '' : 'disabled'} />`
          : '<span class="muted">Req</span>';
        const qtyHtml = li.editableQty && interactive
          ? `<div class="qty-stepper">
               <button type="button" data-qty-delta="-1" data-li="${esc(li.id)}">-</button>
               <span>${li.qty}</span>
               <button type="button" data-qty-delta="1" data-li="${esc(li.id)}">+</button>
             </div>`
          : `${li.qty} ${esc(li.unitLabel)}`;
        return `<tr style="${li.included ? '' : 'opacity:0.45;'}">
          <td>${checkHtml}</td>
          <td><strong>${esc(li.name)}</strong><div class="muted">${esc(li.description || li.sku)}</div></td>
          <td>${esc(li.billingCycle)}</td>
          <td class="num">${qtyHtml}</td>
          <td class="num">${fmtMoney(li.unitPriceCents, p.currency)}</td>
          <td class="num">${li.effectiveDiscountBps > 0 ? `${(li.effectiveDiscountBps / 100).toFixed(1)}%` : '—'}</td>
          <td class="num"><strong>${li.included ? fmtMoney(li.netContractCents, p.currency) : '$0.00'}</strong></td>
        </tr>`;
      })
      .join('')}</tbody></table>`;

    if (interactive) {
      liWrap.querySelectorAll('[data-toggle-li]').forEach((cb) =>
        cb.addEventListener('change', async () => {
          try {
            const res = await portalApi('/api/portal/selection', {
              method: 'POST',
              body: { items: [{ id: cb.getAttribute('data-toggle-li'), selected: cb.checked }] }
            });
            state.proposal = res.proposal;
            renderProposal();
          } catch (err) {
            toast(err.message, true);
          }
        })
      );

      liWrap.querySelectorAll('[data-qty-delta]').forEach((btn) =>
        btn.addEventListener('click', async () => {
          const liId = btn.getAttribute('data-li');
          const delta = Number(btn.getAttribute('data-qty-delta'));
          const li = active.items.find((x) => x.id === liId);
          if (!li) return;
          const nextQty = Math.min(li.maxQty, Math.max(li.minQty, li.qty + delta));
          if (nextQty === li.qty) return;
          try {
            const res = await portalApi('/api/portal/selection', {
              method: 'POST',
              body: { items: [{ id: liId, qty: nextQty }] }
            });
            state.proposal = res.proposal;
            renderProposal();
          } catch (err) {
            toast(err.message, true);
          }
        })
      );
    }

    // Totals
    document.getElementById('drTotalsWrap').innerHTML = active
      ? `<div style="max-width:360px;margin-left:auto;background:rgba(15,23,42,0.75);padding:14px 16px;border-radius:10px;border:1px solid var(--border);">
          <div style="display:flex;justify-content:space-between;padding:4px 0;"><span class="muted">List Total (${p.contractTermMonths} mo)</span><span>${fmtMoney(active.listTcvCents, p.currency)}</span></div>
          <div style="display:flex;justify-content:space-between;padding:4px 0;"><span class="muted">Savings</span><span style="color:#34d399;">-${fmtMoney(active.totalDiscountCents, p.currency)}</span></div>
          <div style="display:flex;justify-content:space-between;padding:4px 0;"><span class="muted">Net Subtotal</span><span>${fmtMoney(active.subtotalTcvCents, p.currency)}</span></div>
          <div style="display:flex;justify-content:space-between;padding:4px 0;"><span class="muted">Tax (${((p.taxBps || 0) / 100).toFixed(2)}%)</span><span>${fmtMoney(active.taxCents, p.currency)}</span></div>
          <div style="display:flex;justify-content:space-between;padding:10px 0 4px;border-top:1px solid var(--border);font-size:18px;font-weight:800;"><span>Grand Total (TCV)</span><span>${fmtMoney(active.grandTotalTcvCents, p.currency)}</span></div>
          <div class="muted" style="text-align:right;">MRR: ${fmtMoney(active.mrrCents, p.currency)} • ACV: ${fmtMoney(active.acvCents, p.currency)}</div>
        </div>`
      : '';

    document.getElementById('drTermsBody').textContent = p.termsText || '';

    // Comments
    document.getElementById('drCommentsList').innerHTML = (p.comments || []).length
      ? p.comments
          .map(
            (c) => `<div style="padding:8px 0;border-bottom:1px solid var(--border);">
          <strong>${esc(c.authorName)}</strong> <span class="muted">${esc(String(c.createdAt || '').slice(0, 19))}</span>
          <div style="margin-top:4px;">${esc(c.body)}</div>
        </div>`
          )
          .join('')
      : '<div class="muted">No questions posted yet.</div>';

    if (!document.getElementById('drCommentAuthor').value) {
      document.getElementById('drCommentAuthor').value = p.clientName || '';
    }
    if (!document.getElementById('accNameInput').value) {
      document.getElementById('accNameInput').value = p.clientName || '';
    }
    if (!document.getElementById('accEmailInput').value) {
      document.getElementById('accEmailInput').value = p.clientEmail || '';
    }

    if (!interactive) {
      document.getElementById('drAcceptFormWrap').innerHTML =
        `<div class="muted">This proposal is currently <strong>${esc(p.status.toUpperCase())}</strong> and locked from further modifications.</div>`;
    }
  }

  async function loadDealRoom() {
    if (!state.token) {
      document.getElementById('portalLoading').innerHTML =
        '<strong>Missing Deal Room Token</strong><div class="muted" style="margin-top:6px;">Open this portal via a signed Deal Room link generated from ProposalForge Studio.</div>';
      return;
    }
    try {
      const res = await portalApi(`/api/portal/proposal?token=${encodeURIComponent(state.token)}`);
      if (res.pinRequired) {
        document.getElementById('portalLoading').style.display = 'none';
        document.getElementById('pinGateSection').style.display = 'block';
        document.getElementById('pinWorkspaceName').textContent = res.summary.workspaceName;
        document.getElementById('pinProposalTitle').textContent = `${res.summary.number} — ${res.summary.title}`;
        return;
      }
      state.proposal = res.proposal;
      renderProposal();
    } catch (err) {
      document.getElementById('portalLoading').innerHTML =
        `<strong style="color:#fb7185;">Unable to open Deal Room</strong><div class="muted" style="margin-top:6px;">${esc(err.message)}</div>`;
    }
  }

  document.getElementById('pinUnlockForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    document.getElementById('pinError').textContent = '';
    try {
      const pin = document.getElementById('pinInput').value.trim();
      const res = await portalApi('/api/portal/unlock', {
        method: 'POST',
        body: { token: state.token, pin }
      });
      state.unlockToken = res.unlockToken;
      state.proposal = res.proposal;
      renderProposal();
      toast('Deal Room unlocked.');
    } catch (err) {
      document.getElementById('pinError').textContent = err.message;
    }
  });

  document.getElementById('drPrintBtn').addEventListener('click', async () => {
    sendTelemetry('download_pdf', 'pricing_table', 'Printable A4 Export', 3000);
    const url = `/api/portal/print?token=${encodeURIComponent(state.token)}${state.unlockToken ? `&unlockToken=${encodeURIComponent(state.unlockToken)}` : ''}`;
    window.open(url, '_blank');
  });

  document.getElementById('drCommentForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await portalApi('/api/portal/comments', {
        method: 'POST',
        body: {
          authorName: document.getElementById('drCommentAuthor').value,
          body: document.getElementById('drCommentBody').value
        }
      });
      document.getElementById('drCommentBody').value = '';
      toast('Question posted to Deal Room.');
      await loadDealRoom();
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.getElementById('drAcceptForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await portalApi('/api/portal/accept', {
        method: 'POST',
        body: {
          signerName: document.getElementById('accNameInput').value,
          signerEmail: document.getElementById('accEmailInput').value,
          signerTitle: document.getElementById('accTitleInput').value,
          poNumber: document.getElementById('accPoInput').value,
          agreedToTerms: document.getElementById('accTermsCheck').checked
        }
      });
      state.proposal = res.proposal;
      renderProposal();
      toast('Proposal accepted & Ed25519 certificate issued!');
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.getElementById('drDeclineBtn').addEventListener('click', async () => {
    const reason = window.prompt('Optional reason for declining this proposal:') || 'Not moving forward at this time';
    try {
      const res = await portalApi('/api/portal/decline', {
        method: 'POST',
        body: { reason }
      });
      state.proposal = res.proposal;
      renderProposal();
      toast('Proposal declined.');
    } catch (err) {
      toast(err.message, true);
    }
  });

  // Periodic section dwell telemetry beacon (every 20s while visible)
  setInterval(() => {
    if (document.visibilityState === 'visible' && state.proposal) {
      sendTelemetry('section_dwell', 'pricing_table', 'Commercial Pricing', 20000);
    }
  }, 20000);

  loadDealRoom();
})();
