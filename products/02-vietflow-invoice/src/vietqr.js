// Curated NAPAS Bank BIN Directory & EMVCo MPM / NAPAS 247 VietQR Engine

export const VIET_BANKS = [
  { bin: '970436', code: 'VCB', shortName: 'Vietcombank', name: 'TMCP Ngoại Thương Việt Nam' },
  { bin: '970407', code: 'TCB', shortName: 'Techcombank', name: 'TMCP Kỹ Thương Việt Nam' },
  { bin: '970422', code: 'MB', shortName: 'MBBank', name: 'TMCP Quân Đội' },
  { bin: '970415', code: 'CTG', shortName: 'VietinBank', name: 'TMCP Công Thương Việt Nam' },
  { bin: '970418', code: 'BIDV', shortName: 'BIDV', name: 'TMCP Đầu Tư và Phát Triển Việt Nam' },
  { bin: '970416', code: 'ACB', shortName: 'ACB', name: 'TMCP Á Châu' },
  { bin: '970432', code: 'VPB', shortName: 'VPBank', name: 'TMCP Việt Nam Thịnh Vượng' },
  { bin: '970423', code: 'TPB', shortName: 'TPBank', name: 'TMCP Tiên Phong' },
  { bin: '970403', code: 'STB', shortName: 'Sacombank', name: 'TMCP Sài Gòn Thương Tín' },
  { bin: '970405', code: 'VBA', shortName: 'Agribank', name: 'Nông Nghiệp và Phát Triển Nông Thôn' },
  { bin: '970448', code: 'OCB', shortName: 'OCB', name: 'TMCP Phương Đông' },
  { bin: '970437', code: 'HDB', shortName: 'HDBank', name: 'TMCP Phát Triển TP.HCM' },
  { bin: '970441', code: 'VIB', shortName: 'VIB', name: 'TMCP Quốc Tế Việt Nam' },
  { bin: '970426', code: 'MSB', shortName: 'MSB', name: 'TMCP Hàng Hải Việt Nam' },
  { bin: '970443', code: 'SHB', shortName: 'SHB', name: 'TMCP Sài Gòn - Hà Nội' },
  { bin: '970431', code: 'EIB', shortName: 'Eximbank', name: 'TMCP Xuất Nhập Khẩu Việt Nam' },
  { bin: '970449', code: 'LPB', shortName: 'LPBank', name: 'TMCP Lộc Phát Việt Nam' },
  { bin: '970406', code: 'DOB', shortName: 'DongABank', name: 'TMCP Đông Á' },
  { bin: '970429', code: 'SCB', shortName: 'SCB', name: 'TMCP Sài Gòn' },
  { bin: '970454', code: 'VCCB', shortName: 'BVBank', name: 'TMCP Bản Việt' },
  { bin: '970414', code: 'OJB', shortName: 'OceanBank', name: 'TMCP Đại Dương' },
  { bin: '970428', code: 'NAB', shortName: 'NamABank', name: 'TMCP Nam Á' },
  { bin: '970438', code: 'BVB', shortName: 'BaoVietBank', name: 'TMCP Bảo Việt' },
  { bin: '970425', code: 'ABB', shortName: 'ABBANK', name: 'TMCP An Bình' },
  { bin: '970424', code: 'SHBVN', shortName: 'ShinhanBank', name: 'TNHH MTV Shinhan Việt Nam' },
  { bin: '970458', code: 'UOB', shortName: 'UOB', name: 'TNHH MTV United Overseas Bank' },
  { bin: '970442', code: 'HLB', shortName: 'HongLeong', name: 'TNHH MTV Hong Leong Việt Nam' },
  { bin: '970434', code: 'IVB', shortName: 'IndovinaBank', name: 'TNHH Indovina' }
];

const BANK_BY_BIN = new Map(VIET_BANKS.map((b) => [b.bin, b]));
const BANK_BY_CODE = new Map(VIET_BANKS.map((b) => [b.code.toUpperCase(), b]));

export function findBank(identifier) {
  if (!identifier) return null;
  const raw = String(identifier).trim();
  if (BANK_BY_BIN.has(raw)) return BANK_BY_BIN.get(raw);
  const upper = raw.toUpperCase();
  if (BANK_BY_CODE.has(upper)) return BANK_BY_CODE.get(upper);
  return (
    VIET_BANKS.find(
      (b) => b.shortName.toUpperCase() === upper || b.name.toUpperCase().includes(upper)
    ) || null
  );
}

/**
 * Normalize Vietnamese diacritics and symbols into bank-safe ASCII for VietQR Tag 62.
 */
export function normalizeVietQRText(input, maxLength = 50) {
  if (!input) return '';
  const stripped = String(input)
    .replace(/đ/g, 'd')
    .replace(/Đ/g, 'D')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^A-Za-z0-9 \-_.\/]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  return stripped.slice(0, maxLength);
}

/**
 * CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF) required by EMVCo MPM Tag 63.
 */
export function computeCrc16Ccitt(payload) {
  let crc = 0xffff;
  const bytes = Buffer.from(payload, 'utf8');
  for (let i = 0; i < bytes.length; i++) {
    crc ^= bytes[i] << 8;
    for (let bit = 0; bit < 8; bit++) {
      if ((crc & 0x8000) !== 0) {
        crc = ((crc << 1) ^ 0x1021) & 0xffff;
      } else {
        crc = (crc << 1) & 0xffff;
      }
    }
  }
  return crc.toString(16).toUpperCase().padStart(4, '0');
}

function tlv(tag, value) {
  const strVal = String(value);
  const byteLen = Buffer.byteLength(strVal, 'utf8');
  if (byteLen > 99) {
    throw new Error(`EMVCo TLV value for tag ${tag} exceeds 99 bytes (${byteLen})`);
  }
  return `${tag}${String(byteLen).padStart(2, '0')}${strVal}`;
}

/**
 * Generate a standard EMVCo / NAPAS IBFT 2.0 VietQR payload string.
 * @param {object} params
 * @param {string} params.bankBin - 6-digit NAPAS BIN or bank short code (e.g. '970436' or 'VCB')
 * @param {string} params.accountNumber - Beneficiary bank account or card number
 * @param {number} [params.amount] - VND integer amount (> 0 produces dynamic QR '12', 0/omitted produces static '11')
 * @param {string} [params.description] - Transfer memo / purpose (Tag 62.08)
 * @param {string} [params.billNumber] - Optional invoice/bill reference (Tag 62.01)
 * @param {'QRIBFTTA'|'QRIBFTTC'} [params.serviceCode='QRIBFTTA'] - Transfer to Account or Card
 * @param {string} [params.currency='704'] - ISO 4217 numeric currency code ('704' = VND)
 */
export function generateVietQR({
  bankBin,
  accountNumber,
  amount,
  description = '',
  billNumber = '',
  serviceCode = 'QRIBFTTA',
  currency = '704'
}) {
  const bank = findBank(bankBin);
  const resolvedBin = bank ? bank.bin : String(bankBin || '').trim();
  if (!/^\d{6}$/.test(resolvedBin)) {
    throw new Error(`Invalid NAPAS Bank BIN: "${bankBin}". Expected 6 digits or valid bank code.`);
  }

  const cleanAccount = String(accountNumber || '').replace(/\s+/g, '');
  if (!/^[A-Za-z0-9]{4,32}$/.test(cleanAccount)) {
    throw new Error('Invalid account number. Expected 4-32 alphanumeric characters.');
  }

  if (serviceCode !== 'QRIBFTTA' && serviceCode !== 'QRIBFTTC') {
    throw new Error(`Unsupported VietQR serviceCode: "${serviceCode}". Use QRIBFTTA or QRIBFTTC.`);
  }

  let amountStr = '';
  let isDynamic = false;
  if (amount !== undefined && amount !== null && amount !== '') {
    const num = Number(amount);
    if (!Number.isFinite(num) || num < 0) {
      throw new Error(`Invalid VietQR amount: "${amount}". Must be a non-negative number.`);
    }
    if (num > 0) {
      // VND uses whole integers; preserve up to 2 decimals only if fractional
      amountStr = Number.isInteger(num) ? String(num) : num.toFixed(2);
      if (amountStr.length > 13) {
        throw new Error('VietQR amount exceeds 13 characters.');
      }
      isDynamic = true;
    }
  }

  // Tag 38: NAPAS Merchant Account Information
  const beneficiaryInfo = tlv('00', resolvedBin) + tlv('01', cleanAccount);
  const napasTemplate =
    tlv('00', 'A000000727') +
    tlv('01', beneficiaryInfo) +
    tlv('02', serviceCode);

  const parts = [
    tlv('00', '01'),
    tlv('01', isDynamic ? '12' : '11'),
    tlv('38', napasTemplate),
    tlv('53', currency)
  ];

  if (isDynamic) {
    parts.push(tlv('54', amountStr));
  }

  parts.push(tlv('58', 'VN'));

  const cleanBill = normalizeVietQRText(billNumber, 25);
  const cleanPurpose = normalizeVietQRText(description, 50);
  if (cleanBill || cleanPurpose) {
    let tag62Body = '';
    if (cleanBill) tag62Body += tlv('01', cleanBill);
    if (cleanPurpose) tag62Body += tlv('08', cleanPurpose);
    parts.push(tlv('62', tag62Body));
  }

  const bodyWithoutCrc = parts.join('') + '6304';
  const crc = computeCrc16Ccitt(bodyWithoutCrc);
  const payload = bodyWithoutCrc + crc;

  return {
    payload,
    crc,
    type: isDynamic ? 'DYNAMIC' : 'STATIC',
    bank: bank || { bin: resolvedBin, code: resolvedBin, shortName: resolvedBin, name: 'Custom Bank' },
    accountNumber: cleanAccount,
    amount: isDynamic ? Number(amountStr) : 0,
    currency,
    description: cleanPurpose,
    billNumber: cleanBill,
    serviceCode
  };
}

function parseTlvMap(str) {
  const result = {};
  let i = 0;
  while (i < str.length) {
    if (i + 4 > str.length) {
      throw new Error(`Truncated TLV header at offset ${i}`);
    }
    const tag = str.slice(i, i + 2);
    const lenStr = str.slice(i + 2, i + 4);
    if (!/^\d{2}$/.test(lenStr)) {
      throw new Error(`Invalid TLV length "${lenStr}" for tag ${tag} at offset ${i}`);
    }
    const len = Number(lenStr);
    const valStart = i + 4;
    const valEnd = valStart + len;
    if (valEnd > str.length) {
      throw new Error(`TLV value out of bounds for tag ${tag}`);
    }
    result[tag] = str.slice(valStart, valEnd);
    i = valEnd;
  }
  return result;
}

export function verifyVietQRCrc(payload) {
  if (typeof payload !== 'string' || payload.length < 12) return false;
  const crcTagIdx = payload.length - 8;
  if (payload.slice(crcTagIdx, crcTagIdx + 4) !== '6304') return false;
  const provided = payload.slice(crcTagIdx + 4).toUpperCase();
  const expected = computeCrc16Ccitt(payload.slice(0, crcTagIdx + 4));
  return provided === expected;
}

export function parseVietQR(payload) {
  if (typeof payload !== 'string' || payload.length < 16) {
    throw new Error('Invalid VietQR payload string');
  }
  const crcValid = verifyVietQRCrc(payload);
  const root = parseTlvMap(payload);
  const napas = root['38'] ? parseTlvMap(root['38']) : {};
  const beneficiary = napas['01'] ? parseTlvMap(napas['01']) : {};
  const additional = root['62'] ? parseTlvMap(root['62']) : {};
  const bankBin = beneficiary['00'] || '';

  return {
    valid: crcValid && root['00'] === '01' && napas['00'] === 'A000000727',
    crcValid,
    payloadFormat: root['00'] || null,
    initiationMethod: root['01'] === '12' ? 'DYNAMIC' : root['01'] === '11' ? 'STATIC' : root['01'],
    guid: napas['00'] || null,
    bankBin,
    bank: findBank(bankBin),
    accountNumber: beneficiary['01'] || null,
    serviceCode: napas['02'] || null,
    currency: root['53'] || null,
    amount: root['54'] ? Number(root['54']) : 0,
    countryCode: root['58'] || null,
    billNumber: additional['01'] || '',
    description: additional['08'] || '',
    crc: root['63'] || null
  };
}
