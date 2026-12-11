'use strict';

(function () {
  let activeCreds = null;

  function el(id) {
    return document.getElementById(id);
  }

  function clearEl(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function showError(msg) {
    const box = el('dropError');
    box.textContent = msg;
    box.classList.remove('hidden');
  }

  function clearError() {
    el('dropError').classList.add('hidden');
  }

  async function initChannel() {
    try {
      const resp = await fetch('/api/public/channel-info');
      const data = await resp.json();
      el('channelTitle').textContent = data.workspaceName || 'Zero-Knowledge Speak-Up Hotline';
      const jSel = el('intakeJurisdiction');
      clearEl(jSel);
      for (const j of data.jurisdictions || []) {
        const opt = document.createElement('option');
        opt.value = j.code;
        opt.textContent = `${j.name} (${j.ackDays}d ack / ${j.feedbackDays}d feedback)`;
        if (j.code === data.defaultJurisdiction) opt.selected = true;
        jSel.appendChild(opt);
      }
      const cSel = el('intakeCategory');
      clearEl(cSel);
      for (const c of data.categories || []) {
        const opt = document.createElement('option');
        opt.value = c.code;
        opt.textContent = c.label;
        cSel.appendChild(opt);
      }
    } catch (err) {
      showError(err.message);
    }
  }

  el('anonymousIntakeForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    clearError();
    try {
      const implicated = el('intakeImplicated')
        .value.split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const resp = await fetch('/api/public/intake', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          jurisdiction: el('intakeJurisdiction').value,
          category: el('intakeCategory').value,
          title: el('intakeTitle').value,
          narrative: el('intakeNarrative').value,
          evidenceNotes: el('intakeEvidence').value,
          implicatedPersons: implicated,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Submission failed');
      const box = el('dropReceipt');
      box.textContent = `SAVED ONCE — WRITE THIS DOWN! Case Code: ${data.caseCode} | One-Time Access Key: ${data.accessKey} | Statutory 7-Day Ack Due: ${data.ackDueAt} | Ed25519 Receipt: ${data.intakeCertificate.certId} | Ethical Wall Recusals: ${data.recusedCount}`;
      box.classList.remove('hidden');
      el('mbCaseCode').value = data.caseCode;
      el('mbAccessKey').value = data.accessKey;
      ev.target.reset();
    } catch (err) {
      showError(err.message);
    }
  });

  async function loadMailbox(caseCode, accessKey) {
    clearError();
    const resp = await fetch('/api/public/mailbox/open', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ caseCode, accessKey }),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || 'Unable to open mailbox');
    activeCreds = { caseCode, accessKey };
    const mb = data.mailbox;
    el('mailboxSection').classList.remove('hidden');
    el('mailboxMeta').textContent = `Case: ${mb.caseCode} | Status: ${mb.status} | 7d Ack SLA: ${mb.sla.ackStatus} | Feedback SLA: ${mb.sla.feedbackStatus} | Ethical Wall Recusals: ${mb.recusalCount} | HR Freeze: ${
      mb.hrFreezeActive ? 'ACTIVE' : 'Inactive'
    }`;
    const list = el('mailboxMessages');
    clearEl(list);
    for (const m of mb.messages || []) {
      const div = document.createElement('div');
      div.className = 'msg-item';
      const meta = document.createElement('div');
      meta.className = 'msg-meta';
      meta.textContent = `${m.senderLabel} — ${m.sentAt}`;
      const body = document.createElement('div');
      body.textContent = m.body;
      div.appendChild(meta);
      div.appendChild(body);
      list.appendChild(div);
    }
    if (!mb.messages || mb.messages.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'status-bar';
      empty.textContent = 'No messages yet. Your report is sealed and awaiting statutory 7-day acknowledgement.';
      list.appendChild(empty);
    }
  }

  el('openMailboxForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await loadMailbox(el('mbCaseCode').value.trim(), el('mbAccessKey').value.trim());
    } catch (err) {
      showError(err.message);
    }
  });

  el('reporterFollowupForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!activeCreds) return;
    clearError();
    try {
      const resp = await fetch('/api/public/mailbox/message', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          caseCode: activeCreds.caseCode,
          accessKey: activeCreds.accessKey,
          body: el('reporterFollowupBody').value,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Failed to send message');
      el('reporterFollowupBody').value = '';
      await loadMailbox(activeCreds.caseCode, activeCreds.accessKey);
    } catch (err) {
      showError(err.message);
    }
  });

  el('reporterRetaliationForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!activeCreds) return;
    clearError();
    try {
      const resp = await fetch('/api/public/mailbox/retaliation', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          caseCode: activeCreds.caseCode,
          accessKey: activeCreds.accessKey,
          actionType: el('repRetType').value,
          description: el('repRetDesc').value,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Failed to submit retaliation alert');
      el('repRetDesc').value = '';
      const box = el('dropReceipt');
      box.textContent = `Emergency Retaliation Alert ${data.incident.id} escalated immediately to the Board Audit Committee with HR Freeze active.`;
      box.classList.remove('hidden');
    } catch (err) {
      showError(err.message);
    }
  });

  initChannel();
})();
