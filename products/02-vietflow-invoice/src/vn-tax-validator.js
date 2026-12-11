// Vietnam Tax ID (Mã Số Thuế - MST) Checksum Validator,
// Vietnamese Accounting Amount-in-Words Converter,
// and Nghị định 123/2020/NĐ-CP & Thông tư 78/2021/TT-BTC E-Invoice Pre-Validator.

const MST_WEIGHTS = [31, 29, 23, 19, 17, 13, 7, 5, 3];

export const VALID_VN_VAT_RATES = ['0', '5', '8', '10', 'KCT', 'KKKNT'];
export const VALID_PAYMENT_METHODS = ['CK', 'TM', 'TM/CK', 'DTCN'];

/**
 * Validate Vietnamese Enterprise Tax ID (10-digit or 13-digit branch MST).
 * Official GDT checksum: d[9] === 10 - (sum(d[i] * W[i]) % 11), with remainder !== 0.
 */
export function validateVietnamMST(rawMst) {
  if (!rawMst || typeof rawMst !== 'string') {
    return { valid: false, normalized: '', type: null, error: 'MST is required.' };
  }
  const trimmed = rawMst.trim();
  const match = trimmed.match(/^(\d{10})(?:-?(\d{3}))?$/);
  if (!match) {
    return {
      valid: false,
      normalized: trimmed,
      type: null,
      error: 'Invalid MST format. Expected 10 digits (XXXXXXXXXX) or 13-digit branch (XXXXXXXXXX-XXX).'
    };
  }

  const base10 = match[1];
  const branch3 = match[2] || null;
  if (branch3 && branch3 === '000') {
    return {
      valid: false,
      normalized: `${base10}-${branch3}`,
      type: 'BRANCH',
      error: 'Branch suffix cannot be 000.'
    };
  }

  let weightedSum = 0;
  for (let i = 0; i < 9; i++) {
    weightedSum += Number(base10[i]) * MST_WEIGHTS[i];
  }
  const remainder = weightedSum % 11;
  const expectedCheckDigit = 10 - remainder;
  const actualCheckDigit = Number(base10[9]);

  const normalized = branch3 ? `${base10}-${branch3}` : base10;
  if (remainder === 0 || actualCheckDigit !== expectedCheckDigit) {
    return {
      valid: false,
      normalized,
      type: branch3 ? 'BRANCH' : 'ENTERPRISE',
      expectedCheckDigit: remainder === 0 ? null : expectedCheckDigit,
      actualCheckDigit,
      error: 'MST checksum verification failed (digit 10 does not match GDT modulo-11 rule).'
    };
  }

  return {
    valid: true,
    normalized,
    type: branch3 ? 'BRANCH' : 'ENTERPRISE',
    error: null
  };
}

/**
 * Generate a valid 10-digit MST from any 9-digit prefix (useful for testing & fixtures).
 */
export function computeMstCheckDigit(nineDigits) {
  const s = String(nineDigits);
  if (!/^\d{9}$/.test(s)) throw new Error('Expected exactly 9 digits');
  let sum = 0;
  for (let i = 0; i < 9; i++) sum += Number(s[i]) * MST_WEIGHTS[i];
  const rem = sum % 11;
  if (rem === 0) return null; // Invalid 9-digit prefix under GDT rule
  return 10 - rem;
}

/**
 * Validate Thông tư 78/2021/TT-BTC Invoice Serial (Ký hiệu hóa đơn).
 * Pattern: [1-6][C|K][2-digit year][T|D|L|M|N|B|G|H][2 uppercase letters], e.g. 1C26TAA
 */
export function validateTT78Serial(serial) {
  if (!serial || typeof serial !== 'string') {
    return { valid: false, error: 'Missing TT78 invoice serial (e.g. 1C26TAA).' };
  }
  const clean = serial.trim().toUpperCase();
  const match = clean.match(/^([1-6])([CK])(\d{2})([TDLMNBGH])([A-Z]{2})$/);
  if (!match) {
    return {
      valid: false,
      error: `Serial "${serial}" does not match TT78 format (e.g. 1C26TAA: [1-6][C/K][YY][T/D/L/M/N/B/G/H][AA]).`
    };
  }
  return {
    valid: true,
    normalized: clean,
    invoiceTypeCode: match[1],
    hasTaxAuthorityCode: match[2] === 'C',
    year: 2000 + Number(match[3]),
    category: match[4],
    customCode: match[5],
    error: null
  };
}

const VN_DIGITS = ['không', 'một', 'hai', 'ba', 'bốn', 'năm', 'sáu', 'bảy', 'tám', 'chín'];
const VN_SCALES = ['', 'nghìn', 'triệu', 'tỷ', 'nghìn tỷ', 'triệu tỷ'];

function readThreeDigits(num, showZeroHundred) {
  const hundred = Math.floor(num / 100);
  const ten = Math.floor((num % 100) / 10);
  const unit = num % 10;
  const parts = [];

  if (hundred > 0 || showZeroHundred) {
    parts.push(`${VN_DIGITS[hundred]} trăm`);
  }

  if (ten > 1) {
    parts.push(`${VN_DIGITS[ten]} mươi`);
    if (unit === 1) parts.push('mốt');
    else if (unit === 4) parts.push('tư');
    else if (unit === 5) parts.push('lăm');
    else if (unit > 0) parts.push(VN_DIGITS[unit]);
  } else if (ten === 1) {
    parts.push('mười');
    if (unit === 5) parts.push('lăm');
    else if (unit > 0) parts.push(VN_DIGITS[unit]);
  } else {
    if (unit > 0) {
      if (hundred > 0 || showZeroHundred) parts.push('lẻ');
      parts.push(VN_DIGITS[unit]);
    }
  }
  return parts.join(' ');
}

/**
 * Convert an integer VND amount into formal Vietnamese accounting text.
 * Example: 15400000 -> "Mười lăm triệu bốn trăm nghìn đồng chẵn."
 */
export function vndToVietnameseWords(amount, currency = 'VND') {
  const num = Math.round(Number(amount || 0));
  if (!Number.isFinite(num)) return '';
  if (num === 0) return currency === 'VND' ? 'Không đồng.' : 'Không.';

  const negative = num < 0;
  let remaining = Math.abs(num);
  const groups = [];
  while (remaining > 0) {
    groups.push(remaining % 1000);
    remaining = Math.floor(remaining / 1000);
  }

  const chunks = [];
  for (let i = groups.length - 1; i >= 0; i--) {
    const g = groups[i];
    if (g === 0) continue;
    const isMostSignificant = i === groups.length - 1;
    const text = readThreeDigits(g, !isMostSignificant);
    const scale = VN_SCALES[i] || '';
    chunks.push(scale ? `${text} ${scale}` : text);
  }

  const raw = (negative ? 'Âm ' : '') + chunks.join(' ').replace(/\s+/g, ' ').trim();
  const capitalized = raw.charAt(0).toUpperCase() + raw.slice(1);
  if (currency === 'VND') {
    const isRound = Math.abs(num) % 1000 === 0;
    return `${capitalized} đồng${isRound ? ' chẵn' : ''}.`;
  }
  return `${capitalized} ${currency}.`;
}

/**
 * Normalize VAT rate value into canonical string token ('0','5','8','10','KCT','KKKNT').
 */
export function normalizeVatRate(rate) {
  if (rate === null || rate === undefined || rate === '') return '10';
  const upper = String(rate).trim().toUpperCase().replace('%', '');
  if (upper === 'KCT' || upper === 'KKKNT') return upper;
  const num = Number(upper);
  if (Number.isFinite(num) && [0, 5, 8, 10].includes(num)) return String(num);
  return upper;
}

/**
 * Calculate line-item totals, multi-rate VAT breakdown, and grand total.
 */
export function calculateInvoiceTotals(items = [], currency = 'VND') {
  const round = (v) => (currency === 'VND' ? Math.round(v) : Math.round(v * 100) / 100);
  const vatBreakdownMap = new Map();
  let subtotal = 0;
  let totalDiscount = 0;
  let totalTax = 0;

  const computedItems = items.map((item, idx) => {
    const qty = Number(item.quantity ?? 1);
    const unitPrice = Number(item.unit_price ?? 0);
    const discountRate = Number(item.discount_rate ?? 0);
    const vatRate = normalizeVatRate(item.vat_rate ?? '8');

    const gross = round(qty * unitPrice);
    const discountAmount = round(gross * (discountRate / 100));
    const preTax = round(gross - discountAmount);
    const numericVat = vatRate === 'KCT' || vatRate === 'KKKNT' ? 0 : Number(vatRate);
    const taxAmount = Number.isFinite(numericVat) ? round(preTax * (numericVat / 100)) : 0;
    const lineTotal = round(preTax + taxAmount);

    subtotal += preTax;
    totalDiscount += discountAmount;
    totalTax += taxAmount;

    if (!vatBreakdownMap.has(vatRate)) {
      vatBreakdownMap.set(vatRate, { vat_rate: vatRate, taxable_amount: 0, tax_amount: 0 });
    }
    const bucket = vatBreakdownMap.get(vatRate);
    bucket.taxable_amount = round(bucket.taxable_amount + preTax);
    bucket.tax_amount = round(bucket.tax_amount + taxAmount);

    return {
      line_no: idx + 1,
      name: String(item.name || '').trim(),
      unit: String(item.unit || 'Gói').trim(),
      quantity: qty,
      unit_price: unitPrice,
      discount_rate: discountRate,
      discount_amount: discountAmount,
      pre_tax_amount: preTax,
      vat_rate: vatRate,
      tax_amount: taxAmount,
      line_total: lineTotal
    };
  });

  const grandTotal = round(subtotal + totalTax);
  return {
    items: computedItems,
    subtotal: round(subtotal),
    total_discount: round(totalDiscount),
    total_tax: round(totalTax),
    grand_total: grandTotal,
    vat_breakdown: Array.from(vatBreakdownMap.values()),
    amount_in_words: vndToVietnameseWords(grandTotal, currency)
  };
}

/**
 * Run Nghị định 123/2020/NĐ-CP & Thông tư 78/2021/TT-BTC pre-validation on an invoice.
 */
export function validateEInvoiceReadiness(invoice, seller = {}) {
  const errors = [];
  const warnings = [];
  const checksPassed = [];

  // 1. Seller details & MST
  if (!seller.company_name || !seller.address) {
    errors.push({ code: 'SELLER_INFO_INCOMPLETE', field: 'seller', message: 'Thiếu tên công ty hoặc địa chỉ bên bán.' });
  } else {
    checksPassed.push('Thông tin pháp lý bên bán đầy đủ');
  }

  const sellerMst = validateVietnamMST(seller.mst || '');
  if (!sellerMst.valid) {
    errors.push({ code: 'SELLER_MST_INVALID', field: 'seller.mst', message: `MST bên bán không hợp lệ: ${sellerMst.error}` });
  } else {
    checksPassed.push(`MST bên bán hợp lệ (${sellerMst.normalized})`);
  }

  // 2. TT78 Serial
  const serialCheck = validateTT78Serial(invoice.serial || seller.default_serial || '');
  if (!serialCheck.valid) {
    if (invoice.doc_type === 'INVOICE') {
      errors.push({ code: 'SERIAL_TT78_INVALID', field: 'serial', message: serialCheck.error });
    } else {
      warnings.push({ code: 'SERIAL_TT78_PENDING', field: 'serial', message: `Chưa có ký hiệu hóa đơn chuẩn TT78 (${serialCheck.error})` });
    }
  } else {
    checksPassed.push(`Ký hiệu hóa đơn chuẩn TT78 (${serialCheck.normalized})`);
  }

  // 3. Buyer details & MST
  const buyer = invoice.buyer || {};
  if (!buyer.name) {
    errors.push({ code: 'BUYER_NAME_MISSING', field: 'buyer.name', message: 'Thiếu tên khách hàng / đơn vị mua hàng.' });
  }
  if (!buyer.address) {
    warnings.push({ code: 'BUYER_ADDRESS_MISSING', field: 'buyer.address', message: 'Nên bổ sung địa chỉ khách hàng trước khi xuất hóa đơn điện tử.' });
  }

  if (buyer.mst) {
    const buyerMst = validateVietnamMST(buyer.mst);
    if (!buyerMst.valid) {
      errors.push({ code: 'BUYER_MST_INVALID', field: 'buyer.mst', message: `MST bên mua không hợp lệ: ${buyerMst.error}` });
    } else {
      checksPassed.push(`MST bên mua hợp lệ (${buyerMst.normalized})`);
    }
  } else if (buyer.is_company !== false) {
    warnings.push({
      code: 'BUYER_MST_EMPTY',
      field: 'buyer.mst',
      message: 'Khách hàng chưa có MST (chỉ phù hợp nếu là khách lẻ / cá nhân không lấy hóa đơn khấu trừ).'
    });
  }

  // 4. Line items & VAT rates
  const items = Array.isArray(invoice.items) ? invoice.items : [];
  if (items.length === 0) {
    errors.push({ code: 'ITEMS_EMPTY', field: 'items', message: 'Hóa đơn phải có ít nhất 1 dòng hàng hóa/dịch vụ.' });
  } else {
    let invalidVatFound = false;
    items.forEach((item, i) => {
      if (!item.name || !String(item.name).trim()) {
        errors.push({ code: 'ITEM_NAME_MISSING', field: `items[${i}].name`, message: `Dòng #${i + 1} thiếu tên hàng hóa/dịch vụ.` });
      }
      if (!(Number(item.quantity) > 0)) {
        errors.push({ code: 'ITEM_QTY_INVALID', field: `items[${i}].quantity`, message: `Dòng #${i + 1} có số lượng không hợp lệ.` });
      }
      if (Number(item.unit_price) < 0 || !Number.isFinite(Number(item.unit_price))) {
        errors.push({ code: 'ITEM_PRICE_INVALID', field: `items[${i}].unit_price`, message: `Dòng #${i + 1} có đơn giá không hợp lệ.` });
      }
      const normVat = normalizeVatRate(item.vat_rate);
      if (!VALID_VN_VAT_RATES.includes(normVat)) {
        invalidVatFound = true;
        errors.push({
          code: 'ITEM_VAT_UNSUPPORTED',
          field: `items[${i}].vat_rate`,
          message: `Dòng #${i + 1} có thuế suất GTGT "${item.vat_rate}" không hợp lệ (chỉ chấp nhận: 0%, 5%, 8%, 10%, KCT, KKKNT).`
        });
      }
    });
    if (!invalidVatFound) {
      checksPassed.push('Toàn bộ thuế suất GTGT tuân thủ quy định hiện hành');
    }
  }

  // 5. Currency & Exchange rate
  const currency = (invoice.currency || 'VND').toUpperCase();
  if (currency !== 'VND' && !(Number(invoice.exchange_rate) > 0)) {
    errors.push({
      code: 'FX_RATE_REQUIRED',
      field: 'exchange_rate',
      message: `Hóa đơn ngoại tệ (${currency}) bắt buộc phải khai báo tỷ giá quy đổi ra VND theo NĐ 123/2020.`
    });
  } else {
    checksPassed.push(`Đồng tiền thanh toán hợp lệ (${currency})`);
  }

  // 6. Payment method & Non-cash VAT deduction compliance
  const paymentMethod = (invoice.payment_method || 'CK').toUpperCase();
  if (!VALID_PAYMENT_METHODS.includes(paymentMethod)) {
    warnings.push({
      code: 'PAYMENT_METHOD_NONSTANDARD',
      field: 'payment_method',
      message: `Hình thức thanh toán "${paymentMethod}" nên dùng chuẩn: CK, TM, TM/CK hoặc DTCN.`
    });
  }

  const calc = calculateInvoiceTotals(items, currency);
  const grandTotalVnd = currency === 'VND' ? calc.grand_total : calc.grand_total * Number(invoice.exchange_rate || 1);
  if (paymentMethod === 'TM' && grandTotalVnd >= 5_000_000) {
    warnings.push({
      code: 'NON_CASH_VAT_COMPLIANCE',
      field: 'payment_method',
      message: 'Tổng tiền >= 5.000.000 VNĐ thanh toán tiền mặt (TM): Lưu ý quy định chứng từ thanh toán không dùng tiền mặt (CK / VietQR) để bên mua được khấu trừ thuế GTGT.'
    });
  } else {
    checksPassed.push('Hình thức thanh toán đáp ứng yêu cầu khấu trừ GTGT');
  }

  // 7. Dates
  if (invoice.issue_date && invoice.due_date && invoice.due_date < invoice.issue_date) {
    errors.push({
      code: 'DUE_BEFORE_ISSUE',
      field: 'due_date',
      message: 'Ngày đến hạn thanh toán không thể sớm hơn ngày lập chứng từ.'
    });
  }

  const penalty = errors.length * 22 + warnings.length * 6;
  const score = Math.max(0, Math.min(100, 100 - penalty));

  return {
    ready_for_einvoice: errors.length === 0,
    score,
    errors,
    warnings,
    checks_passed: checksPassed,
    summary: {
      error_count: errors.length,
      warning_count: warnings.length,
      grand_total: calc.grand_total,
      amount_in_words: calc.amount_in_words
    }
  };
}
