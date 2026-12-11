(() => {
  const params = new URLSearchParams(location.search);
  const token = params.get('token') || '';

  function esc(v) {
    return String(v ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function showError(msg) {
    const err = document.getElementById('portalError');
    err.style.display = 'block';
    err.textContent = msg;
  }

  async function init() {
    if (!token) {
      showError('Missing signed portal token (?token=rs_portal_...). Request a portal link from your provider.');
      return;
    }

    try {
      const [sumRes, ledRes] = await Promise.all([
        fetch(`/api/portal/summary?token=${encodeURIComponent(token)}`),
        fetch(`/api/portal/ledger?token=${encodeURIComponent(token)}&limit=40`)
      ]);

      const sum = await sumRes.json();
      if (!sumRes.ok) throw new Error(sum.error || 'Unauthorized portal session');
      const led = await ledRes.json();

      if (sum.branding?.accentColor) {
        document.documentElement.style.setProperty('--accent', sum.branding.accentColor);
      }

      document.getElementById('portalBrand').textContent = sum.branding?.name || 'Usage & Credit Portal';
      document.getElementById('portalSub').textContent =
        `${sum.tenant.name} (${sum.tenant.id}) · Plan: ${sum.plan?.name || 'Custom'} · Session expires ${sum.permissions.expiresAt.slice(0, 19).replace('T', ' ')} UTC`;

      const badge = document.getElementById('portalProofBadge');
      badge.textContent = sum.ledgerProof?.valid ? 'SHA-256 Ledger Verified' : 'Integrity Warning';
      badge.className = `pill ${sum.ledgerProof?.valid ? 'ok' : 'danger'}`;

      if (sum.permissions.allowExport) {
        const actions = document.getElementById('portalActions');
        const csvBtn = document.createElement('a');
        csvBtn.className = 'btn secondary sm';
        csvBtn.href = `/api/portal/export/csv?token=${encodeURIComponent(token)}`;
        csvBtn.textContent = 'Export CSV';
        const stmtBtn = document.createElement('a');
        stmtBtn.className = 'btn sm';
        stmtBtn.target = '_blank';
        stmtBtn.href = `/api/portal/statement.html?token=${encodeURIComponent(token)}`;
        stmtBtn.textContent = 'Printable Statement';
        actions.append(csvBtn, stmtBtn);
      }

      const w = sum.wallet;
      document.getElementById('portalKpis').innerHTML = `
        <div class="card"><div class="kpi-label">Available Credits</div><div class="kpi-value">${esc(w.availableCredits.toFixed(2))}</div><div class="kpi-sub">Overage: ${esc(w.overagePolicy)}</div></div>
        <div class="card"><div class="kpi-label">Reserved (In-Flight)</div><div class="kpi-value">${esc(w.reservedCredits.toFixed(2))}</div><div class="kpi-sub">${esc((w.activeReservations || []).length)} Active Holds</div></div>
        <div class="card"><div class="kpi-label">Lifetime Consumed</div><div class="kpi-value">${esc(w.lifetimeConsumedCredits.toFixed(2))}</div><div class="kpi-sub">${esc(sum.usage.eventCount)} Metered Events</div></div>
        <div class="card"><div class="kpi-label">Monthly Quota</div><div class="kpi-value">${esc((sum.plan?.monthlyQuotaCredits ?? 0).toLocaleString('en-US'))}</div><div class="kpi-sub">Default RPM: ${esc(sum.plan?.defaultRpm ?? '—')}</div></div>
      `;

      document.getElementById('portalUsageBody').innerHTML = (sum.usage.byMetric || [])
        .map(
          (m) => `<tr>
            <td><code>${esc(m.metric)}</code></td>
            <td class="num">${esc(m.eventCount)}</td>
            <td class="num">${esc(m.quantity.toLocaleString('en-US'))}</td>
            <td class="num"><strong>${esc(m.credits.toFixed(4))}</strong></td>
          </tr>`
        )
        .join('') || '<tr><td colspan="4">No usage recorded yet.</td></tr>';

      document.getElementById('portalLotsBody').innerHTML = (w.activeLots || [])
        .map(
          (l) => `<tr>
            <td><code>${esc(l.source)}</code></td>
            <td class="num"><strong>${esc(l.remainingCredits.toFixed(2))}</strong></td>
            <td>${l.expiresAt ? esc(l.expiresAt.slice(0, 10)) : 'Never'}</td>
          </tr>`
        )
        .join('') || '<tr><td colspan="3">No active credit lots.</td></tr>';

      document.getElementById('portalPoliciesBody').innerHTML = (sum.policies || [])
        .map(
          (p) => `<tr>
            <td><strong>${esc(p.name)}</strong></td>
            <td><code>${esc(p.algorithm)}</code></td>
            <td><code>${esc(p.resourcePattern)}</code></td>
            <td class="num">${esc(p.limit)} / ${esc(p.windowSec)}s</td>
          </tr>`
        )
        .join('') || '<tr><td colspan="4">No rate-limit policies applied.</td></tr>';

      document.getElementById('portalLedgerBody').innerHTML = (led.entries || [])
        .map(
          (e) => `<tr>
            <td>#${esc(e.seq)}</td>
            <td>${esc((e.createdAt || '').slice(0, 19).replace('T', ' '))}</td>
            <td><code>${esc(e.type)}</code></td>
            <td class="num"><strong>${esc(Number(e.amountCredits).toFixed(4))}</strong></td>
            <td>${esc(e.description)}</td>
          </tr>`
        )
        .join('') || '<tr><td colspan="5">No ledger entries yet.</td></tr>';

      document.getElementById('portalContent').style.display = 'block';
    } catch (err) {
      showError(`Portal Error: ${err.message}`);
    }
  }

  init();
})();
