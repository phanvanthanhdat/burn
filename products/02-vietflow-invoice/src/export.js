// Exports: Printable Bilingual A4 HTML (with Offline SVG VietQR), TT78-Ready XML, and Excel-Safe UTF-8 BOM CSV

import { generateVietQR } from './vietqr.js';
import { renderQrSvg } from './qr-encoder.js';

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function escapeXml(value) {
  return escapeHtml(value).replace(/'/g, '&apos;');
}

function formatMoney(amount, currency = 'VND') {
  const n = Number(amount || 0);
  if (currency === 'VND') {
    return `${Math.round(n).toLocaleString('vi-VN')} ₫`;
  }
  return `${n.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })} ${currency}`;
}

export function buildInvoiceVietQR(invoice, seller) {
  const bankBin = invoice.bank_bin || seller.bank_bin;
  const bankAccount = invoice.bank_account || seller.bank_account;
  if (!bankBin || !bankAccount) return null;

  const remaining = Math.max(0, Number(invoice.balance_due ?? invoice.grand_total ?? 0));
  const amountForQr = invoice.currency === 'VND' ? remaining : 0;
  const memo = `TT ${invoice.doc_number} ${invoice.buyer?.name || ''}`;

  const qrData = generateVietQR({
    bankBin,
    accountNumber: bankAccount,
    amount: amountForQr,
    description: memo,
    billNumber: invoice.doc_number
  });
  const svgResult = renderQrSvg(qrData.payload, {
    sizePx: 210,
    title: `VietQR ${invoice.doc_number}`
  });

  return {
    ...qrData,
    accountName: invoice.bank_account_name || seller.bank_account_name || seller.company_name,
    svg: svgResult.svg,
    qrVersion: svgResult.version
  };
}

/**
 * Generate a self-contained, print-ready A4 Bilingual (VN/EN) HTML document with embedded SVG VietQR.
 */
export function renderPrintableInvoiceHtml(invoice, seller) {
  const docTitles = {
    QUOTE: { vn: 'BÁO GIÁ DỊCH VỤ', en: 'COMMERCIAL QUOTATION' },
    PROFORMA: { vn: 'ĐỀ NGHỊ THANH TOÁN', en: 'PROFORMA INVOICE' },
    INVOICE: { vn: 'HÓA ĐƠN BÁN HÀNG / DỊCH VỤ', en: 'INVOICE' }
  };
  const title = docTitles[invoice.doc_type] || docTitles.INVOICE;
  const qr = buildInvoiceVietQR(invoice, seller);

  const itemRows = (invoice.items || [])
    .map(
      (item, idx) => `
      <tr>
        <td class="c">${idx + 1}</td>
        <td><strong>${escapeHtml(item.name)}</strong></td>
        <td class="c">${escapeHtml(item.unit)}</td>
        <td class="r">${item.quantity}</td>
        <td class="r">${formatMoney(item.unit_price, invoice.currency)}</td>
        <td class="c">${item.vat_rate === 'KCT' || item.vat_rate === 'KKKNT' ? item.vat_rate : `${item.vat_rate}%`}</td>
        <td class="r"><strong>${formatMoney(item.line_total, invoice.currency)}</strong></td>
      </tr>`
    )
    .join('');

  const vatRows = (invoice.vat_breakdown || [])
    .map(
      (b) => `
      <tr>
        <td>Thuế GTGT (${escapeHtml(b.vat_rate === 'KCT' || b.vat_rate === 'KKKNT' ? b.vat_rate : `${b.vat_rate}%`)})</td>
        <td class="r">${formatMoney(b.taxable_amount, invoice.currency)}</td>
        <td class="r">${formatMoney(b.tax_amount, invoice.currency)}</td>
      </tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8" />
  <title>${escapeHtml(invoice.doc_number)} — ${escapeHtml(seller.company_name)}</title>
  <style>
    * { box-sizing: border-box; }
    body { font-family: 'Segoe UI', Roboto, Arial, sans-serif; color: #0f172a; margin: 0; padding: 24px; background: #f1f5f9; }
    .sheet { max-width: 820px; margin: 0 auto; background: #fff; padding: 36px 40px; border-radius: 10px; box-shadow: 0 8px 30px rgba(15,23,42,0.08); }
    .header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #0f766e; padding-bottom: 18px; gap: 24px; }
    .seller h1 { margin: 0 0 6px; font-size: 20px; color: #0f766e; }
    .seller p { margin: 2px 0; font-size: 13px; color: #475569; }
    .doc-meta { text-align: right; }
    .doc-meta .vn { font-size: 20px; font-weight: 800; color: #0f172a; }
    .doc-meta .en { font-size: 11px; letter-spacing: 1.5px; color: #64748b; margin-bottom: 10px; }
    .doc-meta p { margin: 2px 0; font-size: 13px; }
    .buyer-box { margin: 20px 0; padding: 14px 16px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; font-size: 13px; }
    .buyer-box h3 { margin: 0 0 6px; font-size: 12px; text-transform: uppercase; letter-spacing: 0.8px; color: #64748b; }
    .buyer-box p { margin: 3px 0; }
    table { width: 100%; border-collapse: collapse; margin-top: 14px; font-size: 13px; }
    th { background: #0f172a; color: #fff; padding: 9px 10px; text-align: left; font-weight: 600; }
    td { padding: 9px 10px; border-bottom: 1px solid #e2e8f0; }
    .c { text-align: center; }
    .r { text-align: right; }
    .bottom-grid { display: flex; justify-content: space-between; align-items: flex-start; gap: 24px; margin-top: 22px; }
    .qr-panel { display: flex; gap: 14px; align-items: center; padding: 12px; border: 1px solid #cbd5e1; border-radius: 8px; background: #f8fafc; flex: 1; }
    .qr-panel svg { width: 138px; height: 138px; flex-shrink: 0; border-radius: 6px; border: 1px solid #e2e8f0; }
    .qr-info { font-size: 12px; color: #334155; }
    .qr-info .badge { display: inline-block; background: #0f766e; color: #fff; padding: 2px 8px; border-radius: 4px; font-size: 10px; font-weight: 700; margin-bottom: 6px; }
    .totals { width: 300px; font-size: 13px; }
    .totals .row { display: flex; justify-content: space-between; padding: 5px 0; }
    .totals .grand { font-size: 16px; font-weight: 800; color: #0f766e; border-top: 2px solid #0f172a; padding-top: 8px; margin-top: 6px; }
    .words { margin-top: 14px; font-size: 13px; font-style: italic; color: #334155; background: #f0fdfa; padding: 8px 12px; border-left: 3px solid #0f766e; }
    .vat-table { margin-top: 16px; max-width: 440px; font-size: 12px; }
    .vat-table th { background: #e2e8f0; color: #0f172a; padding: 6px 8px; }
    .vat-table td { padding: 5px 8px; }
    .sign-grid { display: flex; justify-content: space-between; margin-top: 34px; text-align: center; font-size: 13px; }
    .sign-grid div { width: 42%; }
    .sign-space { height: 64px; }
    .print-bar { max-width: 820px; margin: 0 auto 14px; display: flex; justify-content: flex-end; gap: 10px; }
    .btn { background: #0f766e; color: #fff; border: none; padding: 8px 16px; border-radius: 6px; font-weight: 600; cursor: pointer; }
    @media print {
      body { background: #fff; padding: 0; }
      .sheet { box-shadow: none; padding: 0; border-radius: 0; }
      .print-bar { display: none; }
    }
  </style>
</head>
<body>
  <div class="print-bar">
    <button class="btn" onclick="window.print()">In / Lưu PDF (Print / Save PDF)</button>
  </div>
  <div class="sheet">
    <div class="header">
      <div class="seller">
        <h1>${escapeHtml(seller.company_name)}</h1>
        <p><strong>MST:</strong> ${escapeHtml(seller.mst || '—')}</p>
        <p><strong>Địa chỉ:</strong> ${escapeHtml(seller.address || '—')}</p>
        <p><strong>Email / ĐT:</strong> ${escapeHtml(seller.email || '')} ${seller.phone ? `• ${escapeHtml(seller.phone)}` : ''}</p>
      </div>
      <div class="doc-meta">
        <div class="vn">${title.vn}</div>
        <div class="en">${title.en}</div>
        <p><strong>Số / No.:</strong> ${escapeHtml(invoice.doc_number)}</p>
        ${invoice.serial ? `<p><strong>Ký hiệu / Serial:</strong> ${escapeHtml(invoice.serial)}</p>` : ''}
        <p><strong>Ngày lập:</strong> ${escapeHtml(invoice.issue_date)}</p>
        <p><strong>Hạn thanh toán:</strong> ${escapeHtml(invoice.due_date || '—')}</p>
      </div>
    </div>

    <div class="buyer-box">
      <h3>Khách hàng / Bill To</h3>
      <p><strong>${escapeHtml(invoice.buyer?.name || 'Khách lẻ')}</strong></p>
      ${invoice.buyer?.mst ? `<p><strong>MST:</strong> ${escapeHtml(invoice.buyer.mst)}</p>` : ''}
      ${invoice.buyer?.address ? `<p><strong>Địa chỉ:</strong> ${escapeHtml(invoice.buyer.address)}</p>` : ''}
      <p><strong>Hình thức thanh toán:</strong> ${escapeHtml(invoice.payment_method || 'CK')} • <strong>Trạng thái:</strong> ${escapeHtml(invoice.status)}</p>
    </div>

    <table>
      <thead>
        <tr>
          <th class="c" style="width:40px">STT</th>
          <th>Tên hàng hóa, dịch vụ / Description</th>
          <th class="c" style="width:65px">ĐVT</th>
          <th class="r" style="width:60px">SL</th>
          <th class="r" style="width:125px">Đơn giá</th>
          <th class="c" style="width:65px">VAT</th>
          <th class="r" style="width:135px">Thành tiền</th>
        </tr>
      </thead>
      <tbody>${itemRows}</tbody>
    </table>

    <div class="words">
      <strong>Số tiền viết bằng chữ:</strong> ${escapeHtml(invoice.amount_in_words || '')}
    </div>

    <div class="bottom-grid">
      ${
        qr
          ? `<div class="qr-panel">
              ${qr.svg}
              <div class="qr-info">
                <div class="badge">NAPAS 247 • VIETQR</div>
                <div><strong>Ngân hàng:</strong> ${escapeHtml(qr.bank.shortName)} (${escapeHtml(qr.bank.bin)})</div>
                <div><strong>STK:</strong> ${escapeHtml(qr.accountNumber)}</div>
                <div><strong>Chủ TK:</strong> ${escapeHtml(qr.accountName)}</div>
                <div><strong>Số tiền:</strong> ${formatMoney(invoice.balance_due ?? invoice.grand_total, invoice.currency)}</div>
                <div><strong>Nội dung CK:</strong> ${escapeHtml(qr.description)}</div>
              </div>
            </div>`
          : '<div style="flex:1"></div>'
      }
      <div class="totals">
        <div class="row"><span>Cộng tiền hàng (Subtotal):</span><strong>${formatMoney(invoice.subtotal, invoice.currency)}</strong></div>
        <div class="row"><span>Tổng thuế GTGT (VAT):</span><strong>${formatMoney(invoice.total_tax, invoice.currency)}</strong></div>
        <div class="row grand"><span>Tổng thanh toán:</span><span>${formatMoney(invoice.grand_total, invoice.currency)}</span></div>
        ${
          Number(invoice.paid_amount || 0) > 0
            ? `<div class="row"><span>Đã thanh toán (Paid):</span><span>${formatMoney(invoice.paid_amount, invoice.currency)}</span></div>
               <div class="row"><span><strong>Còn phải thu (Balance Due):</strong></span><strong>${formatMoney(invoice.balance_due, invoice.currency)}</strong></div>`
            : ''
        }
      </div>
    </div>

    ${
      vatRows
        ? `<table class="vat-table">
            <thead><tr><th>Tổng hợp thuế GTGT</th><th class="r">Doanh số chưa thuế</th><th class="r">Tiền thuế GTGT</th></tr></thead>
            <tbody>${vatRows}</tbody>
          </table>`
        : ''
    }

    ${invoice.notes ? `<p style="margin-top:16px;font-size:12px;color:#475569"><strong>Ghi chú:</strong> ${escapeHtml(invoice.notes)}</p>` : ''}

    <div class="sign-grid">
      <div><strong>ĐẠI DIỆN BÊN MUA</strong><div class="sign-space"></div><em>(Ký, ghi rõ họ tên)</em></div>
      <div><strong>ĐẠI DIỆN BÊN BÁN</strong><div class="sign-space"></div><strong>${escapeHtml(seller.company_name)}</strong></div>
    </div>
  </div>
</body>
</html>`;
}

/**
 * Generate Thông tư 78 / Nghị định 123 aligned XML payload for e-invoice provider import.
 */
export function exportInvoiceTT78Xml(invoice, seller) {
  const itemsXml = (invoice.items || [])
    .map(
      (item, idx) => `    <HHDVu>
      <STT>${idx + 1}</STT>
      <THHDVu>${escapeXml(item.name)}</THHDVu>
      <DVTinh>${escapeXml(item.unit)}</DVTinh>
      <SLuong>${item.quantity}</SLuong>
      <DGia>${item.unit_price}</DGia>
      <TLCKhau>${item.discount_rate || 0}</TLCKhau>
      <STCKhau>${item.discount_amount || 0}</STCKhau>
      <ThTien>${item.pre_tax_amount}</ThTien>
      <TSuat>${escapeXml(item.vat_rate === 'KCT' || item.vat_rate === 'KKKNT' ? item.vat_rate : `${item.vat_rate}%`)}</TSuat>
      <TThue>${item.tax_amount}</TThue>
      <TgTTTBSo>${item.line_total}</TgTTTBSo>
    </HHDVu>`
    )
    .join('\n');

  const vatXml = (invoice.vat_breakdown || [])
    .map(
      (b) => `    <LTSuat>
      <TSuat>${escapeXml(b.vat_rate === 'KCT' || b.vat_rate === 'KKKNT' ? b.vat_rate : `${b.vat_rate}%`)}</TSuat>
      <ThTien>${b.taxable_amount}</ThTien>
      <TThue>${b.tax_amount}</TThue>
    </LTSuat>`
    )
    .join('\n');

  return `<?xml version="1.0" encoding="UTF-8"?>
<HDon>
  <DLHDon Id="${escapeXml(invoice.id)}">
    <TTChung>
      <PBan>2.0.1</PBan>
      <THDon>${escapeXml(invoice.doc_type === 'INVOICE' ? 'HÓA ĐƠN GIÁ TRỊ GIA TĂNG' : 'CHỨNG TỪ ĐỀ NGHỊ THANH TOÁN')}</THDon>
      <KHHDon>${escapeXml(invoice.serial || seller.default_serial || '')}</KHHDon>
      <SHDon>${escapeXml(invoice.doc_number)}</SHDon>
      <NLap>${escapeXml(invoice.issue_date)}</NLap>
      <DVTTe>${escapeXml(invoice.currency || 'VND')}</DVTTe>
      <TGia>${Number(invoice.exchange_rate || 1)}</TGia>
      <HTTToan>${escapeXml(invoice.payment_method || 'CK')}</HTTToan>
    </TTChung>
    <NDHDon>
      <NBan>
        <Ten>${escapeXml(seller.company_name)}</Ten>
        <MST>${escapeXml(seller.mst)}</MST>
        <DChi>${escapeXml(seller.address)}</DChi>
        <STKNHang>${escapeXml(seller.bank_account || '')}</STKNHang>
        <TNHang>${escapeXml(seller.bank_name || '')}</TNHang>
      </NBan>
      <NMua>
        <Ten>${escapeXml(invoice.buyer?.name || '')}</Ten>
        <MST>${escapeXml(invoice.buyer?.mst || '')}</MST>
        <DChi>${escapeXml(invoice.buyer?.address || '')}</DChi>
      </NMua>
      <DSHHDVu>
${itemsXml}
      </DSHHDVu>
      <TToan>
        <THTTLTSuat>
${vatXml}
        </THTTLTSuat>
        <TgTCThue>${invoice.subtotal}</TgTCThue>
        <TgTThue>${invoice.total_tax}</TgTThue>
        <TgTTTBSo>${invoice.grand_total}</TgTTTBSo>
        <TgTTTBChu>${escapeXml(invoice.amount_in_words || '')}</TgTTTBChu>
      </TToan>
    </NDHDon>
  </DLHDon>
</HDon>`;
}

/**
 * Export invoices ledger as UTF-8 BOM CSV (opens directly in Excel with clean Vietnamese characters).
 */
export function exportInvoicesCsv(invoices = []) {
  const headers = [
    'DocNumber',
    'Type',
    'Serial',
    'Status',
    'IssueDate',
    'DueDate',
    'BuyerName',
    'BuyerMST',
    'Currency',
    'Subtotal',
    'TotalVAT',
    'GrandTotal',
    'PaidAmount',
    'BalanceDue',
    'PaymentMethod',
    'EInvoiceReady'
  ];

  const csvCell = (val) => {
    const s = String(val ?? '');
    if (/[",\r\n]/.test(s)) return `"${s.replace(/"/g, '""')}"`;
    return s;
  };

  const lines = [headers.join(',')];
  for (const inv of invoices) {
    lines.push(
      [
        inv.doc_number,
        inv.doc_type,
        inv.serial || '',
        inv.status,
        inv.issue_date,
        inv.due_date || '',
        inv.buyer?.name || '',
        inv.buyer?.mst || '',
        inv.currency || 'VND',
        inv.subtotal,
        inv.total_tax,
        inv.grand_total,
        inv.paid_amount || 0,
        inv.balance_due ?? inv.grand_total,
        inv.payment_method || 'CK',
        inv.einvoice_validation?.ready_for_einvoice ? 'YES' : 'NO'
      ]
        .map(csvCell)
        .join(',')
    );
  }
  return '\uFEFF' + lines.join('\r\n');
}
