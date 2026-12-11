// VietFlow Invoice & VietQR Studio — Drop-In JavaScript SDK
// Exposes both zero-dependency offline engines AND HTTP API client for SaaS/Self-Hosted deployments.

export {
  VIET_BANKS,
  findBank,
  normalizeVietQRText,
  computeCrc16Ccitt,
  generateVietQR,
  parseVietQR,
  verifyVietQRCrc
} from '../src/vietqr.js';

export { encodeQrMatrix, renderQrSvg } from '../src/qr-encoder.js';

export {
  VALID_VN_VAT_RATES,
  VALID_PAYMENT_METHODS,
  validateVietnamMST,
  computeMstCheckDigit,
  validateTT78Serial,
  vndToVietnameseWords,
  normalizeVatRate,
  calculateInvoiceTotals,
  validateEInvoiceReadiness
} from '../src/vn-tax-validator.js';

export {
  buildInvoiceVietQR,
  renderPrintableInvoiceHtml,
  exportInvoiceTT78Xml,
  exportInvoicesCsv
} from '../src/export.js';

export class VietFlowClient {
  constructor({ baseUrl = 'http://127.0.0.1:4320', apiKey = '' } = {}) {
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.apiKey = apiKey;
  }

  async _request(method, endpoint, body) {
    const headers = { 'Content-Type': 'application/json' };
    if (this.apiKey) headers['X-API-Key'] = this.apiKey;
    const res = await fetch(`${this.baseUrl}${endpoint}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined
    });
    const text = await res.text();
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = text;
    }
    if (!res.ok) {
      const msg = typeof parsed === 'object' && parsed?.error ? parsed.error : `HTTP ${res.status}`;
      throw new Error(msg);
    }
    return parsed;
  }

  health() {
    return this._request('GET', '/api/health');
  }

  getMetrics() {
    return this._request('GET', '/api/v1/metrics');
  }

  listDocuments(params = {}) {
    const qs = new URLSearchParams(
      Object.entries(params).filter(([, v]) => v !== undefined && v !== null && v !== '')
    ).toString();
    return this._request('GET', `/api/v1/documents${qs ? `?${qs}` : ''}`);
  }

  getDocument(id) {
    return this._request('GET', `/api/v1/documents/${encodeURIComponent(id)}`);
  }

  createDocument(payload) {
    return this._request('POST', '/api/v1/documents', payload);
  }

  convertDocument(id, targetType = 'INVOICE') {
    return this._request('POST', `/api/v1/documents/${encodeURIComponent(id)}/convert`, {
      target_type: targetType
    });
  }

  recordPayment(id, payment) {
    return this._request('POST', `/api/v1/documents/${encodeURIComponent(id)}/payments`, payment);
  }

  generateVietQR(params) {
    return this._request('POST', '/api/v1/vietqr/generate', params);
  }

  validateMST(mst) {
    return this._request('POST', '/api/v1/validate/mst', { mst });
  }

  validateEInvoice(invoice, seller) {
    return this._request('POST', '/api/v1/validate/einvoice', { invoice, seller });
  }
}
