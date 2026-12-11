const $ = (id) => document.getElementById(id);

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

async function boot() {
  const params = new URLSearchParams(window.location.search);
  const token = params.get('token') || '';
  if (!token) {
    $('portalError').textContent = 'Missing signed portal token in URL (?token=...).';
    $('portalError').classList.remove('hidden');
    return;
  }

  try {
    const res = await fetch(`/api/portal/status?token=${encodeURIComponent(token)}`);
    const data = await res.json();
    if (!res.ok) throw new Error(data?.error?.message || `HTTP ${res.status}`);

    $('portalTitle').textContent = data.label || `${data.tenantId} Pipeline Portal`;
    $('portalMeta').textContent = `Tenant: ${data.tenantId} · Link expires: ${data.expiresAt}`;

    const s = data.summary;
    $('portalKpis').innerHTML = [
      { label: 'Workflows', val: s.workflows },
      { label: 'Completed Jobs', val: s.byStatus.completed },
      { label: 'Queued / Active', val: `${s.byStatus.queued + s.byStatus.delayed} / ${s.byStatus.active}` },
      { label: 'Failed / DLQ', val: s.byStatus.dead }
    ]
      .map(
        (c) => `<div class="card">
          <div class="kpi-label">${escapeHtml(c.label)}</div>
          <div class="kpi-val">${escapeHtml(c.val)}</div>
        </div>`
      )
      .join('');

    $('portalWorkflows').innerHTML =
      data.workflows.length === 0
        ? '<tr><td colspan="4" class="muted">No workflows found for this tenant.</td></tr>'
        : data.workflows
            .map((w) => {
              const done = w.nodes.filter((n) => n.status === 'completed').length;
              return `<tr>
                <td><strong>${escapeHtml(w.name)}</strong><div class="mono muted">${escapeHtml(w.id)}</div></td>
                <td><span class="badge badge-${escapeHtml(w.status)}">${escapeHtml(w.status)}</span></td>
                <td class="mono">${done} / ${w.nodes.length}</td>
                <td class="mono muted">${escapeHtml(w.createdAt.slice(0, 19))}</td>
              </tr>`;
            })
            .join('');

    $('portalJobs').innerHTML =
      data.jobs.length === 0
        ? '<tr><td colspan="6" class="muted">No jobs found for this tenant.</td></tr>'
        : data.jobs
            .map(
              (j) => `<tr>
                <td class="mono">${escapeHtml(j.id)}</td>
                <td class="mono">${escapeHtml(j.queue)}</td>
                <td>${escapeHtml(j.name)}</td>
                <td><span class="badge badge-${escapeHtml(j.status)}">${escapeHtml(j.status)}</span></td>
                <td class="mono">${j.progress}%</td>
                <td class="mono">${j.durationMs != null ? `${j.durationMs} ms` : '-'}</td>
              </tr>`
            )
            .join('');

    $('portalContent').classList.remove('hidden');
  } catch (err) {
    $('portalError').textContent = `Portal Error: ${err.message}`;
    $('portalError').classList.remove('hidden');
  }
}

boot();
