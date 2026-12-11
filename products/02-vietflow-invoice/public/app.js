// VietFlow Invoice & VietQR Studio — Frontend Controller (Zero External Dependencies)

const state = {
  seller: null,
  banks: [],
  customers: [],
  catalog: [],
  documents: [],
  metrics: null,
  builderLines: [],
  lastToolSvg: ''
};

const $ = (sel) => document.querySelector(sel);

async function api(method, url, body) {
  const res = await fetch(url, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: body !== undefined ? JSON.stringify(body) : undefined
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function fmtVnd(n, currency = 'VND') {
  const num = Number(n || 0);
  if (currency === 'VND') return `${Math.round(num).toLocaleString('vi-VN')} ₫`;
  return `${num.toLocaleString('en-US', { minimumFractionDigits: 2 })} ${currency}`;
}

function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function toast(msg) {
  const el = $('#toast');
  el.textContent = msg;
  el.classList.add('show');
  setTimeout(() => el.classList.remove('show'), 2800);
}

function statusBadge(doc) {
  if (doc.is_overdue) return `<span class="badge badge-danger">QUÁ HẠN (${doc.overdue_days}d)</span>`;
  const map = {
    PAID: '<span class="badge badge-success">ĐÃ THU ĐỦ</span>',
    PARTIAL: '<span class="badge badge-warning">THU 1 PHẦN</span>',
    SENT: '<span class="badge badge-info">ĐÃ GỬI</span>',
    DRAFT: '<span class="badge badge-neutral">NHÁP</span>',
    VOID: '<span class="badge badge-neutral">ĐÃ HỦY</span>'
  };
  return map[doc.status] || `<span class="badge badge-neutral">${esc(doc.status)}</span>`;
}

function einvoiceBadge(doc) {
  const v = doc.einvoice_validation;
  if (!v) return '—';
  if (v.ready_for_einvoice) return `<span class="badge badge-success">✓ ${v.score}%</span>`;
  return `<span class="badge badge-danger">! ${v.errors.length} lỗi</span>`;
}

// ---- Navigation ----
const VIEW_META = {
  dashboard: ['Tổng quan Tài chính & Công nợ', 'Theo dõi doanh thu, đối soát VietQR và chuẩn hóa hóa đơn điện tử Nghị định 123 / TT78'],
  documents: ['Hóa đơn, Đề nghị TT & Báo giá', 'Quản lý vòng đời chứng từ, ghi nhận thanh toán, in PDF VietQR & xuất XML TT78'],
  builder: ['Tạo Chứng từ Mới', 'Tự động tính đa thuế suất GTGT, viết tiền bằng chữ, kiểm định HĐĐT & sinh VietQR động'],
  tools: ['VietQR Studio & Kiểm tra MST', 'Tạo mã VietQR chuẩn EMVCo/NAPAS 100% offline và kiểm tra thuật toán MST Tổng cục Thuế'],
  settings: ['Khách hàng (CRM) & Hồ sơ Doanh nghiệp', 'Cấu hình thông tin pháp lý, tài khoản nhận tiền VietQR và danh bạ khách hàng']
};

function switchView(viewName) {
  document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
  document.querySelectorAll('.nav-item').forEach((n) => n.classList.remove('active'));
  $(`#view-${viewName}`)?.classList.add('active');
  document.querySelector(`.nav-item[data-view="${viewName}"]`)?.classList.add('active');
  const [title, sub] = VIEW_META[viewName] || ['', ''];
  $('#page-title').textContent = title;
  $('#page-subtitle').textContent = sub;
}

// ---- Initial Load ----
async function refreshAll() {
  const [banksRes, sellerRes, custRes, catRes, docsRes, metricsRes] = await Promise.all([
    api('GET', '/api/v1/banks'),
    api('GET', '/api/v1/seller'),
    api('GET', '/api/v1/customers'),
    api('GET', '/api/v1/catalog'),
    api('GET', '/api/v1/documents'),
    api('GET', '/api/v1/metrics')
  ]);
  state.banks = banksRes.banks;
  state.seller = sellerRes.seller;
  state.customers = custRes.customers;
  state.catalog = catRes.catalog;
  state.documents = docsRes.documents;
  state.metrics = metricsRes;

  $('#sidebar-seller-name').textContent = state.seller.company_name;
  renderDashboard();
  renderDocumentsTable();
  populateSelectors();
  renderSettings();
}

// ---- Dashboard ----
function renderDashboard() {
  const m = state.metrics;
  const f = m.financials_vnd;
  $('#kpi-grid').innerHTML = `
    <div class="kpi-card">
      <div class="kpi-label">Tổng giá trị đã xuất</div>
      <div class="kpi-value teal">${fmtVnd(f.total_invoiced)}</div>
      <div class="kpi-sub">${m.counts.invoices_and_proforma} hóa đơn • Báo giá mở: ${fmtVnd(f.quote_pipeline)}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Đã thu về tài khoản</div>
      <div class="kpi-value green">${fmtVnd(f.total_collected)}</div>
      <div class="kpi-sub">Tỷ lệ thu hồi: ${f.collection_rate_pct}% (${m.counts.paid_count} đã thu đủ)</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Công nợ phải thu</div>
      <div class="kpi-value amber">${fmtVnd(f.total_outstanding)}</div>
      <div class="kpi-sub">Thuế GTGT đầu ra: ${fmtVnd(f.total_vat)}</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Công nợ quá hạn</div>
      <div class="kpi-value red">${fmtVnd(f.total_overdue)}</div>
      <div class="kpi-sub">${m.counts.overdue_count} chứng từ cần nhắc thanh toán</div>
    </div>
  `;

  $('#collection-rate-badge').textContent = `Thu hồi: ${f.collection_rate_pct}%`;
  $('#einvoice-ready-badge').textContent = `${m.counts.einvoice_ready_count}/${m.counts.invoices_and_proforma} đạt chuẩn`;

  const maxBucket = Math.max(1, m.aging_vnd.current, m.aging_vnd.days_1_30, m.aging_vnd.days_31_60, m.aging_vnd.days_61_plus);
  const buckets = [
    { label: 'Trong hạn (Current)', val: m.aging_vnd.current, color: '#0f766e' },
    { label: 'Quá hạn 1 – 30 ngày', val: m.aging_vnd.days_1_30, color: '#f59e0b' },
    { label: 'Quá hạn 31 – 60 ngày', val: m.aging_vnd.days_31_60, color: '#ea580c' },
    { label: 'Quá hạn > 60 ngày', val: m.aging_vnd.days_61_plus, color: '#dc2626' }
  ];
  $('#aging-bars').innerHTML = buckets
    .map(
      (b) => `
      <div class="aging-row">
        <div class="aging-row-head"><span>${b.label}</span><strong>${fmtVnd(b.val)}</strong></div>
        <div class="aging-track"><div class="aging-fill" style="width:${Math.round((b.val / maxBucket) * 100)}%;background:${b.color}"></div></div>
      </div>`
    )
    .join('');

  const overdueDocs = state.documents.filter((d) => d.is_overdue);
  const warnDocs = state.documents.filter((d) => !d.einvoice_validation?.ready_for_einvoice);
  const alerts = [];
  if (overdueDocs.length) {
    overdueDocs.forEach((d) =>
      alerts.push(
        `<div class="alert-item err"><strong>${esc(d.doc_number)}</strong> (${esc(d.buyer?.name)}) quá hạn ${d.overdue_days} ngày — còn nợ <strong>${fmtVnd(d.balance_due, d.currency)}</strong>.</div>`
      )
    );
  }
  if (warnDocs.length) {
    warnDocs.forEach((d) =>
      alerts.push(
        `<div class="alert-item warn"><strong>${esc(d.doc_number)}</strong> chưa đạt chuẩn HĐĐT (${d.einvoice_validation.errors.length} lỗi cần bổ sung).</div>`
      )
    );
  }
  if (!alerts.length) {
    alerts.push('<div class="alert-item">Tất cả hóa đơn đang hoạt động đều hợp lệ chuẩn NĐ 123 / TT78 và không có cảnh báo nghiêm trọng.</div>');
  }
  $('#dashboard-alerts').innerHTML = alerts.join('');

  $('#recent-docs-tbody').innerHTML = state.documents
    .slice(0, 6)
    .map(
      (d) => `
      <tr>
        <td><strong>${esc(d.doc_number)}</strong><div class="muted">${esc(d.doc_type)}</div></td>
        <td>${esc(d.buyer?.name || '—')}<div class="muted">${esc(d.buyer?.mst || '')}</div></td>
        <td>${esc(d.issue_date)}<div class="muted">Hạn: ${esc(d.due_date || '—')}</div></td>
        <td class="r"><strong>${fmtVnd(d.grand_total, d.currency)}</strong></td>
        <td class="r">${fmtVnd(d.balance_due, d.currency)}</td>
        <td>${statusBadge(d)}</td>
        <td>${einvoiceBadge(d)}</td>
        <td class="r"><button class="btn btn-secondary btn-sm" onclick="openDocModal('${esc(d.id)}')">Chi tiết / QR</button></td>
      </tr>`
    )
    .join('');
}

// ---- Documents List ----
function renderDocumentsTable() {
  const q = ($('#doc-search')?.value || '').trim().toLowerCase();
  const typeF = $('#doc-type-filter')?.value || '';
  const statusF = $('#doc-status-filter')?.value || '';

  const filtered = state.documents.filter((d) => {
    if (typeF && d.doc_type !== typeF) return false;
    if (statusF === 'OVERDUE' && !d.is_overdue) return false;
    if (statusF && statusF !== 'OVERDUE' && d.status !== statusF) return false;
    if (q) {
      const hay = `${d.doc_number} ${d.buyer?.name || ''} ${d.buyer?.mst || ''}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  $('#all-docs-tbody').innerHTML = filtered
    .map(
      (d) => `
      <tr>
        <td><strong>${esc(d.doc_number)}</strong><div class="muted">${esc(d.serial || '')}</div></td>
        <td><span class="badge badge-neutral">${esc(d.doc_type)}</span></td>
        <td><strong>${esc(d.buyer?.name || '—')}</strong><div class="muted">MST: ${esc(d.buyer?.mst || 'Không có')}</div></td>
        <td>${esc(d.issue_date)}<div class="muted">→ ${esc(d.due_date || '—')}</div></td>
        <td class="r"><strong>${fmtVnd(d.grand_total, d.currency)}</strong></td>
        <td class="r">
          <div style="color:#059669">${fmtVnd(d.paid_amount, d.currency)}</div>
          <div class="muted">Nợ: ${fmtVnd(d.balance_due, d.currency)}</div>
        </td>
        <td>${statusBadge(d)}</td>
        <td>${einvoiceBadge(d)}</td>
        <td class="r">
          <div class="inline-actions" style="justify-content:flex-end">
            <button class="btn btn-secondary btn-sm" onclick="openDocModal('${esc(d.id)}')">QR / Thu tiền</button>
            ${
              d.doc_type === 'QUOTE'
                ? `<button class="btn btn-primary btn-sm" onclick="convertDoc('${esc(d.id)}')">→ Hóa đơn</button>`
                : ''
            }
            <a class="btn btn-ghost btn-sm" href="/api/v1/documents/${esc(d.id)}/print" target="_blank">In PDF</a>
          </div>
        </td>
      </tr>`
    )
    .join('');
}

window.convertDoc = async (id) => {
  try {
    const res = await api('POST', `/api/v1/documents/${id}/convert`, { target_type: 'INVOICE' });
    toast(`Đã chuyển đổi thành ${res.document.doc_number}`);
    await refreshAll();
  } catch (e) {
    toast(`Lỗi: ${e.message}`);
  }
};

window.openDocModal = async (id) => {
  try {
    const { document: doc, vietqr } = await api('GET', `/api/v1/documents/${id}`);
    $('#modal-title').textContent = `${doc.doc_number} — ${doc.buyer?.name || ''}`;
    const v = doc.einvoice_validation;

    const payList = (doc.payments || []).length
      ? doc.payments
          .map(
            (p) =>
              `<div class="alert-item"><strong>${fmtVnd(p.amount, doc.currency)}</strong> • ${esc(p.paid_at)} • ${esc(p.method)} ${p.reference ? `(Ref: ${esc(p.reference)})` : ''}</div>`
          )
          .join('')
      : '<div class="muted">Chưa có giao dịch thanh toán nào.</div>';

    $('#modal-body').innerHTML = `
      <div class="two-col" style="margin-bottom:16px">
        <div>
          <div style="margin-bottom:8px">${statusBadge(doc)} ${einvoiceBadge(doc)}</div>
          <div><strong>Tổng thanh toán:</strong> ${fmtVnd(doc.grand_total, doc.currency)}</div>
          <div><strong>Đã thanh toán:</strong> ${fmtVnd(doc.paid_amount, doc.currency)}</div>
          <div><strong>Còn phải thu:</strong> <strong style="color:#dc2626">${fmtVnd(doc.balance_due, doc.currency)}</strong></div>
          <div class="muted" style="margin-top:6px"><em>${esc(doc.amount_in_words)}</em></div>

          <div class="inline-actions" style="margin-top:12px;flex-wrap:wrap">
            <a class="btn btn-primary btn-sm" href="/api/v1/documents/${esc(doc.id)}/print" target="_blank">🖨 In A4 / Lưu PDF</a>
            <a class="btn btn-secondary btn-sm" href="/api/v1/documents/${esc(doc.id)}/xml" download>⬇ XML TT78</a>
          </div>
        </div>
        <div class="qr-preview-box">
          ${vietqr ? vietqr.svg : '<div class="muted">Chưa cấu hình TK ngân hàng.</div>'}
          ${vietqr ? `<div class="muted">${esc(vietqr.bank.shortName)} • ${esc(vietqr.accountNumber)}<br/>ND: ${esc(vietqr.description)}</div>` : ''}
        </div>
      </div>

      ${
        doc.balance_due > 0 && doc.doc_type !== 'QUOTE'
          ? `<div style="padding:12px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;margin-bottom:14px">
              <strong>Ghi nhận thanh toán (VietQR / Chuyển khoản)</strong>
              <div class="form-grid-3" style="margin-top:8px;margin-bottom:0">
                <input id="m-pay-amount" type="number" class="input" value="${doc.balance_due}" />
                <input id="m-pay-ref" class="input" placeholder="Mã giao dịch ngân hàng (FT...)" />
                <button class="btn btn-primary" onclick="submitPayment('${esc(doc.id)}')">✓ Xác nhận thu tiền</button>
              </div>
            </div>`
          : ''
      }

      <div style="margin-bottom:12px">
        <strong>Lịch sử thanh toán</strong>
        <div class="alert-list" style="margin-top:6px">${payList}</div>
      </div>

      <div>
        <strong>Kết quả Tiền kiểm HĐĐT (Điểm: ${v.score}/100)</strong>
        <div class="alert-list" style="margin-top:6px">
          ${v.errors.map((e) => `<div class="alert-item err">❌ ${esc(e.message)}</div>`).join('')}
          ${v.warnings.map((w) => `<div class="alert-item warn">⚠ ${esc(w.message)}</div>`).join('')}
          ${v.checks_passed.map((c) => `<div class="alert-item">✓ ${esc(c)}</div>`).join('')}
        </div>
      </div>
    `;
    $('#doc-modal').classList.add('open');
  } catch (e) {
    toast(`Lỗi: ${e.message}`);
  }
};

window.submitPayment = async (docId) => {
  try {
    const amount = Number($('#m-pay-amount').value);
    const reference = $('#m-pay-ref').value;
    await api('POST', `/api/v1/documents/${docId}/payments`, { amount, reference, method: 'VIETQR' });
    toast('Đã ghi nhận thanh toán thành công!');
    $('#doc-modal').classList.remove('open');
    await refreshAll();
  } catch (e) {
    toast(`Lỗi: ${e.message}`);
  }
};

// ---- Selectors ----
function populateSelectors() {
  const bankOptions = state.banks
    .map((b) => `<option value="${esc(b.bin)}">${esc(b.shortName)} (${esc(b.code)}) — ${esc(b.bin)}</option>`)
    .join('');
  $('#t-bank-bin').innerHTML = bankOptions;
  $('#s-bank-bin').innerHTML = bankOptions;

  $('#b-customer-select').innerHTML =
    '<option value="">-- Nhập thủ công --</option>' +
    state.customers.map((c) => `<option value="${esc(c.id)}">${esc(c.name)} (${esc(c.mst || 'Khách lẻ')})</option>`).join('');

  $('#b-catalog-picker').innerHTML =
    '<option value="">+ Thêm từ danh mục mẫu</option>' +
    state.catalog.map((c) => `<option value="${esc(c.id)}">${esc(c.name)} (${fmtVnd(c.unit_price)})</option>`).join('');
}

// ---- Builder ----
function initBuilder() {
  const today = new Date().toISOString().slice(0, 10);
  const due = new Date(Date.now() + 14 * 86400000).toISOString().slice(0, 10);
  $('#b-issue-date').value = today;
  $('#b-due-date').value = due;
  $('#b-serial').value = state.seller?.default_serial || '1C26TAA';
  if (!state.builderLines.length) {
    state.builderLines = [
      { name: 'Dịch vụ phát triển phần mềm', unit: 'Gói', quantity: 1, unit_price: 15000000, discount_rate: 0, vat_rate: '8' }
    ];
  }
  renderBuilderLines();
  runLiveBuilderPreview();
}

function renderBuilderLines() {
  $('#builder-lines').innerHTML = state.builderLines
    .map(
      (line, i) => `
      <div class="line-row">
        <input class="input" placeholder="Tên hàng hóa / dịch vụ" value="${esc(line.name)}" oninput="updateLine(${i}, 'name', this.value)" />
        <input class="input" placeholder="ĐVT" value="${esc(line.unit)}" oninput="updateLine(${i}, 'unit', this.value)" />
        <input class="input" type="number" min="1" value="${line.quantity}" oninput="updateLine(${i}, 'quantity', Number(this.value))" />
        <input class="input" type="number" min="0" step="1000" value="${line.unit_price}" oninput="updateLine(${i}, 'unit_price', Number(this.value))" />
        <input class="input" type="number" min="0" max="100" title="Chiết khấu %" value="${line.discount_rate}" oninput="updateLine(${i}, 'discount_rate', Number(this.value))" />
        <select class="input" onchange="updateLine(${i}, 'vat_rate', this.value)">
          ${['0', '5', '8', '10', 'KCT', 'KKKNT']
            .map((r) => `<option value="${r}" ${String(line.vat_rate) === r ? 'selected' : ''}>${r === 'KCT' || r === 'KKKNT' ? r : `${r}%`}</option>`)
            .join('')}
        </select>
        <button class="btn btn-danger btn-sm" onclick="removeLine(${i})">✕</button>
      </div>`
    )
    .join('');
}

window.updateLine = (idx, key, val) => {
  state.builderLines[idx][key] = val;
  scheduleBuilderPreview();
};

window.removeLine = (idx) => {
  if (state.builderLines.length <= 1) return;
  state.builderLines.splice(idx, 1);
  renderBuilderLines();
  scheduleBuilderPreview();
};

let previewTimer = null;
function scheduleBuilderPreview() {
  clearTimeout(previewTimer);
  previewTimer = setTimeout(runLiveBuilderPreview, 220);
}

function getBuilderPayload() {
  return {
    doc_type: $('#b-doc-type').value,
    serial: $('#b-serial').value,
    payment_method: $('#b-payment-method').value,
    issue_date: $('#b-issue-date').value,
    due_date: $('#b-due-date').value,
    currency: 'VND',
    buyer: {
      name: $('#b-buyer-name').value,
      mst: $('#b-buyer-mst').value,
      address: $('#b-buyer-address').value,
      is_company: true
    },
    items: state.builderLines,
    notes: $('#b-notes').value
  };
}

async function runLiveBuilderPreview() {
  if (!state.seller) return;
  const payload = getBuilderPayload();
  try {
    const res = await api('POST', '/api/v1/validate/einvoice', { invoice: payload });
    const c = res.calculated;
    $('#b-subtotal').textContent = fmtVnd(c.subtotal);
    $('#b-tax').textContent = fmtVnd(c.total_tax);
    $('#b-grand').textContent = fmtVnd(c.grand_total);
    $('#b-amount-words').textContent = c.amount_in_words;
    $('#b-vat-breakdown').innerHTML = c.vat_breakdown
      .map((b) => `<span class="vat-chip">VAT ${esc(b.vat_rate)}${b.vat_rate.length <= 2 ? '%' : ''}: ${fmtVnd(b.tax_amount)}</span>`)
      .join('');

    const badge = $('#b-score-badge');
    badge.textContent = `${res.score}/100`;
    badge.className = `badge ${res.ready_for_einvoice ? 'badge-success' : 'badge-danger'}`;

    $('#b-validation-panel').innerHTML =
      res.errors.map((e) => `<div class="alert-item err">❌ ${esc(e.message)}</div>`).join('') +
      res.warnings.map((w) => `<div class="alert-item warn">⚠ ${esc(w.message)}</div>`).join('') +
      res.checks_passed.map((p) => `<div class="alert-item">✓ ${esc(p)}</div>`).join('');

    if (state.seller.bank_bin && state.seller.bank_account && c.grand_total > 0) {
      const qr = await api('POST', '/api/v1/vietqr/generate', {
        bank_bin: state.seller.bank_bin,
        account_number: state.seller.bank_account,
        amount: c.grand_total,
        description: `TT ${payload.buyer.name || 'KHACH HANG'}`,
        size_px: 196
      });
      $('#b-qr-preview').innerHTML = `${qr.svg}<div class="muted">${esc(qr.bank.shortName)} • ${esc(qr.accountNumber)}<br/><strong>${fmtVnd(c.grand_total)}</strong></div>`;
    } else {
      $('#b-qr-preview').innerHTML = '<div class="muted">Nhập giá trị > 0 để sinh mã VietQR động.</div>';
    }
  } catch (e) {
    $('#b-validation-panel').innerHTML = `<div class="alert-item err">${esc(e.message)}</div>`;
  }
}

// ---- Settings & Customers ----
function renderSettings() {
  const s = state.seller;
  if (!s) return;
  $('#s-company').value = s.company_name || '';
  $('#s-mst').value = s.mst || '';
  $('#s-serial').value = s.default_serial || '';
  $('#s-address').value = s.address || '';
  $('#s-email').value = s.email || '';
  $('#s-phone').value = s.phone || '';
  $('#s-bank-bin').value = s.bank_bin || '970436';
  $('#s-bank-account').value = s.bank_account || '';
  $('#s-bank-owner').value = s.bank_account_name || '';

  $('#t-bank-bin').value = s.bank_bin || '970436';
  $('#t-account').value = s.bank_account || '';

  $('#customers-list').innerHTML = state.customers
    .map(
      (c) => `
      <div class="customer-item">
        <div>
          <strong>${esc(c.name)}</strong>
          <div class="muted">MST: ${esc(c.mst || '—')} • ${esc(c.address || 'Chưa có địa chỉ')}</div>
        </div>
        <button class="btn btn-danger btn-sm" onclick="deleteCust('${esc(c.id)}')">Xóa</button>
      </div>`
    )
    .join('');
}

window.deleteCust = async (id) => {
  try {
    await api('DELETE', `/api/v1/customers/${id}`);
    toast('Đã xóa khách hàng.');
    await refreshAll();
  } catch (e) {
    toast(`Lỗi: ${e.message}`);
  }
};

// ---- Event Bindings ----
document.querySelectorAll('.nav-item').forEach((btn) =>
  btn.addEventListener('click', () => {
    switchView(btn.dataset.view);
    if (btn.dataset.view === 'builder') initBuilder();
  })
);
document.querySelectorAll('[data-goto]').forEach((btn) =>
  btn.addEventListener('click', () => switchView(btn.dataset.goto))
);
$('#btn-quick-new').addEventListener('click', () => {
  switchView('builder');
  initBuilder();
});
$('#btn-close-modal').addEventListener('click', () => $('#doc-modal').classList.remove('open'));
$('#doc-modal').addEventListener('click', (e) => {
  if (e.target.id === 'doc-modal') $('#doc-modal').classList.remove('open');
});

['#doc-search', '#doc-type-filter', '#doc-status-filter'].forEach((sel) =>
  $(sel).addEventListener('input', renderDocumentsTable)
);

$('#b-customer-select').addEventListener('change', (e) => {
  const c = state.customers.find((x) => x.id === e.target.value);
  if (c) {
    $('#b-buyer-name').value = c.name;
    $('#b-buyer-mst').value = c.mst || '';
    $('#b-buyer-address').value = c.address || '';
    scheduleBuilderPreview();
  }
});

$('#b-catalog-picker').addEventListener('change', (e) => {
  const item = state.catalog.find((x) => x.id === e.target.value);
  if (item) {
    state.builderLines.push({
      name: item.name,
      unit: item.unit,
      quantity: 1,
      unit_price: item.unit_price,
      discount_rate: 0,
      vat_rate: item.vat_rate
    });
    e.target.value = '';
    renderBuilderLines();
    scheduleBuilderPreview();
  }
});

$('#btn-add-line').addEventListener('click', () => {
  state.builderLines.push({ name: '', unit: 'Gói', quantity: 1, unit_price: 0, discount_rate: 0, vat_rate: '8' });
  renderBuilderLines();
});

['#b-doc-type', '#b-serial', '#b-payment-method', '#b-issue-date', '#b-due-date', '#b-buyer-name', '#b-buyer-mst', '#b-buyer-address', '#b-notes'].forEach(
  (sel) => $(sel).addEventListener('input', scheduleBuilderPreview)
);

$('#btn-save-doc').addEventListener('click', async () => {
  try {
    const payload = getBuilderPayload();
    const res = await api('POST', '/api/v1/documents', payload);
    toast(`Đã tạo thành công ${res.document.doc_number}!`);
    await refreshAll();
    switchView('documents');
    openDocModal(res.document.id);
  } catch (e) {
    toast(`Lỗi: ${e.message}`);
  }
});

$('#btn-gen-qr').addEventListener('click', async () => {
  try {
    const res = await api('POST', '/api/v1/vietqr/generate', {
      bank_bin: $('#t-bank-bin').value,
      account_number: $('#t-account').value,
      amount: $('#t-amount').value ? Number($('#t-amount').value) : 0,
      description: $('#t-desc').value,
      size_px: 240
    });
    state.lastToolSvg = res.svg;
    $('#btn-download-svg').disabled = false;
    $('#t-qr-result').innerHTML = `
      <div class="qr-preview-box">
        ${res.svg}
        <div><strong>${esc(res.bank.shortName)}</strong> • STK: <strong>${esc(res.accountNumber)}</strong> • ${res.type} • CRC: <code>${esc(res.crc)}</code></div>
        <div class="qr-payload-code">${esc(res.payload)}</div>
      </div>`;
  } catch (e) {
    toast(`Lỗi VietQR: ${e.message}`);
  }
});

$('#btn-download-svg').addEventListener('click', () => {
  if (!state.lastToolSvg) return;
  const blob = new Blob([state.lastToolSvg], { type: 'image/svg+xml' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'vietqr-vietflow.svg';
  a.click();
});

$('#btn-check-mst').addEventListener('click', async () => {
  const res = await api('POST', '/api/v1/validate/mst', { mst: $('#t-mst-input').value });
  $('#t-mst-result').innerHTML = res.valid
    ? `<strong style="color:#059669">✓ HỢP LỆ</strong> — MST: <code>${esc(res.normalized)}</code> (${esc(res.type)})`
    : `<strong style="color:#dc2626">✗ KHÔNG HỢP LỆ</strong> — ${esc(res.error)}`;
});

$('#btn-check-serial').addEventListener('click', async () => {
  const res = await api('POST', '/api/v1/validate/serial', { serial: $('#t-serial-input').value });
  $('#t-serial-result').innerHTML = res.valid
    ? `<strong style="color:#059669">✓ CHUẨN TT78</strong> — Năm ${res.year} • ${res.hasTaxAuthorityCode ? 'Có mã CQT (C)' : 'Không mã CQT (K)'} • Loại ${res.invoiceTypeCode}`
    : `<strong style="color:#dc2626">✗ SAI ĐỊNH DẠNG</strong> — ${esc(res.error)}`;
});

$('#btn-save-seller').addEventListener('click', async () => {
  try {
    await api('PUT', '/api/v1/seller', {
      company_name: $('#s-company').value,
      mst: $('#s-mst').value,
      default_serial: $('#s-serial').value,
      address: $('#s-address').value,
      email: $('#s-email').value,
      phone: $('#s-phone').value,
      bank_bin: $('#s-bank-bin').value,
      bank_account: $('#s-bank-account').value,
      bank_account_name: $('#s-bank-owner').value
    });
    toast('Đã cập nhật hồ sơ doanh nghiệp & tài khoản VietQR!');
    await refreshAll();
  } catch (e) {
    toast(`Lỗi: ${e.message}`);
  }
});

$('#btn-add-customer').addEventListener('click', async () => {
  try {
    await api('POST', '/api/v1/customers', {
      name: $('#c-name').value,
      mst: $('#c-mst').value,
      address: $('#c-address').value
    });
    $('#c-name').value = '';
    $('#c-mst').value = '';
    $('#c-address').value = '';
    toast('Đã thêm khách hàng mới!');
    await refreshAll();
  } catch (e) {
    toast(`Lỗi: ${e.message}`);
  }
});

refreshAll().catch((err) => toast(`Khởi động lỗi: ${err.message}`));
