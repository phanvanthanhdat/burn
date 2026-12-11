// VietFlow Invoice & VietQR Studio — Zero-Dependency HTTP Server & REST API

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { VietFlowStore } from './store.js';
import { VIET_BANKS, generateVietQR, parseVietQR } from './vietqr.js';
import { renderQrSvg } from './qr-encoder.js';
import {
  validateVietnamMST,
  validateTT78Serial,
  validateEInvoiceReadiness,
  calculateInvoiceTotals,
  vndToVietnameseWords
} from './vn-tax-validator.js';
import {
  buildInvoiceVietQR,
  renderPrintableInvoiceHtml,
  exportInvoiceTT78Xml,
  exportInvoicesCsv
} from './export.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const PUBLIC_DIR = path.join(ROOT_DIR, 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml; charset=utf-8',
  '.png': 'image/png',
  '.ico': 'image/x-icon'
};

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body)
  });
  res.end(body);
}

function sendText(res, statusCode, contentType, body, extraHeaders = {}) {
  res.writeHead(statusCode, {
    'Content-Type': contentType,
    'Content-Length': Buffer.byteLength(body, 'utf8'),
    ...extraHeaders
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > 2 * 1024 * 1024) {
        reject(new Error('Request payload exceeds 2MB limit.'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error('Invalid JSON request body.'));
      }
    });
    req.on('error', reject);
  });
}

function checkApiAuth(req, apiKey) {
  if (!apiKey) return true;
  const authHeader = req.headers['authorization'] || '';
  const xKey = req.headers['x-api-key'] || '';
  if (xKey === apiKey) return true;
  if (authHeader.startsWith('Bearer ') && authHeader.slice(7).trim() === apiKey) return true;
  return false;
}

export function createVietFlowServer(options = {}) {
  const dataPath = options.dataPath || path.join(ROOT_DIR, 'data', 'vietflow-state.json');
  const apiKey = options.apiKey ?? process.env.VIETFLOW_API_KEY ?? '';
  const store = new VietFlowStore(dataPath);

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || '/', `http://${req.headers.host || '127.0.0.1'}`);
      const pathname = url.pathname;
      const method = req.method || 'GET';

      // CORS for API integrations
      if (pathname.startsWith('/api/')) {
        res.setHeader('Access-Control-Allow-Origin', '*');
        res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, PUT, DELETE, OPTIONS');
        res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-API-Key');
        if (method === 'OPTIONS') {
          res.writeHead(204);
          return res.end();
        }
      }

      // Public health endpoint
      if (method === 'GET' && pathname === '/api/health') {
        return sendJson(res, 200, {
          ok: true,
          service: 'vietflow-invoice',
          version: '1.0.0',
          timestamp: new Date().toISOString()
        });
      }

      // Optional API key protection for /api/v1/*
      if (pathname.startsWith('/api/v1/') && !checkApiAuth(req, apiKey)) {
        return sendJson(res, 401, { error: 'Unauthorized: valid API key required.' });
      }

      // ---- Reference & Utility Endpoints ----
      if (method === 'GET' && pathname === '/api/v1/banks') {
        return sendJson(res, 200, { banks: VIET_BANKS });
      }

      if (method === 'GET' && pathname === '/api/v1/metrics') {
        const asOfDate = url.searchParams.get('as_of') || undefined;
        return sendJson(res, 200, store.getMetrics(asOfDate));
      }

      if (method === 'GET' && pathname === '/api/v1/seller') {
        return sendJson(res, 200, { seller: store.getSeller() });
      }

      if ((method === 'PUT' || method === 'PATCH') && pathname === '/api/v1/seller') {
        const body = await readJsonBody(req);
        const seller = store.updateSeller(body);
        return sendJson(res, 200, { seller });
      }

      // ---- VietQR Endpoints ----
      if (method === 'POST' && pathname === '/api/v1/vietqr/generate') {
        const body = await readJsonBody(req);
        const qr = generateVietQR({
          bankBin: body.bank_bin || body.bankBin,
          accountNumber: body.account_number || body.accountNumber,
          amount: body.amount,
          description: body.description || '',
          billNumber: body.bill_number || body.billNumber || '',
          serviceCode: body.service_code || body.serviceCode || 'QRIBFTTA'
        });
        const rendered = renderQrSvg(qr.payload, {
          sizePx: Number(body.size_px || 240),
          title: `VietQR ${qr.bank.shortName}`
        });
        return sendJson(res, 200, { ...qr, svg: rendered.svg, qr_version: rendered.version });
      }

      if (method === 'POST' && pathname === '/api/v1/vietqr/parse') {
        const body = await readJsonBody(req);
        const parsed = parseVietQR(body.payload || '');
        return sendJson(res, 200, parsed);
      }

      // ---- Vietnam Tax & E-Invoice Pre-Validation Endpoints ----
      if (method === 'POST' && pathname === '/api/v1/validate/mst') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateVietnamMST(body.mst || ''));
      }

      if (method === 'POST' && pathname === '/api/v1/validate/serial') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, validateTT78Serial(body.serial || ''));
      }

      if (method === 'POST' && pathname === '/api/v1/validate/einvoice') {
        const body = await readJsonBody(req);
        const seller = body.seller || store.getSeller();
        const invoice = body.invoice || body;
        const calc = calculateInvoiceTotals(invoice.items || [], invoice.currency || 'VND');
        const report = validateEInvoiceReadiness(invoice, seller);
        return sendJson(res, 200, { ...report, calculated: calc });
      }

      if (method === 'GET' && pathname === '/api/v1/utils/amount-words') {
        const amount = Number(url.searchParams.get('amount') || 0);
        const currency = (url.searchParams.get('currency') || 'VND').toUpperCase();
        return sendJson(res, 200, { amount, currency, words: vndToVietnameseWords(amount, currency) });
      }

      // ---- Customers & Catalog ----
      if (method === 'GET' && pathname === '/api/v1/customers') {
        const search = url.searchParams.get('search') || '';
        return sendJson(res, 200, { customers: store.listCustomers(search) });
      }

      if (method === 'POST' && pathname === '/api/v1/customers') {
        const body = await readJsonBody(req);
        const customer = store.createCustomer(body);
        return sendJson(res, 201, { customer });
      }

      const custDeleteMatch = pathname.match(/^\/api\/v1\/customers\/([^/]+)$/);
      if (method === 'DELETE' && custDeleteMatch) {
        const ok = store.deleteCustomer(custDeleteMatch[1]);
        if (!ok) return sendJson(res, 404, { error: 'Customer not found.' });
        return sendJson(res, 200, { deleted: true });
      }

      if (method === 'GET' && pathname === '/api/v1/catalog') {
        return sendJson(res, 200, { catalog: store.listCatalog() });
      }

      if (method === 'POST' && pathname === '/api/v1/catalog') {
        const body = await readJsonBody(req);
        const item = store.createCatalogItem(body);
        return sendJson(res, 201, { item });
      }

      // ---- Documents (Invoices / Quotes / Proforma) ----
      if (method === 'GET' && pathname === '/api/v1/documents') {
        const docs = store.listDocuments({
          doc_type: url.searchParams.get('doc_type'),
          status: url.searchParams.get('status'),
          search: url.searchParams.get('search')
        });
        return sendJson(res, 200, { documents: docs });
      }

      if (method === 'GET' && pathname === '/api/v1/documents/export.csv') {
        const docs = store.listDocuments();
        const csv = exportInvoicesCsv(docs);
        return sendText(res, 200, 'text/csv; charset=utf-8', csv, {
          'Content-Disposition': 'attachment; filename="vietflow-ledger.csv"'
        });
      }

      if (method === 'POST' && pathname === '/api/v1/documents') {
        const body = await readJsonBody(req);
        const doc = store.createDocument(body);
        return sendJson(res, 201, { document: doc });
      }

      const docMatch = pathname.match(/^\/api\/v1\/documents\/([^/]+)$/);
      if (docMatch) {
        const docId = docMatch[1];
        if (method === 'GET') {
          const doc = store.getDocument(docId);
          if (!doc) return sendJson(res, 404, { error: 'Document not found.' });
          const vietqr = buildInvoiceVietQR(doc, store.getSeller());
          return sendJson(res, 200, { document: doc, vietqr });
        }
        if (method === 'PATCH' || method === 'PUT') {
          const body = await readJsonBody(req);
          const doc = store.updateDocument(docId, body);
          if (!doc) return sendJson(res, 404, { error: 'Document not found.' });
          return sendJson(res, 200, { document: doc });
        }
        if (method === 'DELETE') {
          const ok = store.deleteDocument(docId);
          if (!ok) return sendJson(res, 404, { error: 'Document not found.' });
          return sendJson(res, 200, { deleted: true });
        }
      }

      const docActionMatch = pathname.match(/^\/api\/v1\/documents\/([^/]+)\/(payments|convert|vietqr|print|xml)$/);
      if (docActionMatch) {
        const [, docId, action] = docActionMatch;
        if (action === 'payments' && method === 'POST') {
          const body = await readJsonBody(req);
          const doc = store.recordPayment(docId, body);
          if (!doc) return sendJson(res, 404, { error: 'Document not found.' });
          return sendJson(res, 200, { document: doc });
        }
        if (action === 'convert' && method === 'POST') {
          const body = await readJsonBody(req);
          const converted = store.convertDocument(docId, body.target_type || 'INVOICE');
          if (!converted) return sendJson(res, 404, { error: 'Source document not found.' });
          return sendJson(res, 201, { document: converted });
        }
        if (action === 'vietqr' && method === 'GET') {
          const doc = store.getDocument(docId);
          if (!doc) return sendJson(res, 404, { error: 'Document not found.' });
          const vietqr = buildInvoiceVietQR(doc, store.getSeller());
          if (!vietqr) return sendJson(res, 400, { error: 'Seller bank account is not configured.' });
          return sendJson(res, 200, { vietqr });
        }
        if (action === 'print' && method === 'GET') {
          const doc = store.getDocument(docId);
          if (!doc) return sendJson(res, 404, { error: 'Document not found.' });
          const html = renderPrintableInvoiceHtml(doc, store.getSeller());
          return sendText(res, 200, 'text/html; charset=utf-8', html);
        }
        if (action === 'xml' && method === 'GET') {
          const doc = store.getDocument(docId);
          if (!doc) return sendJson(res, 404, { error: 'Document not found.' });
          const xml = exportInvoiceTT78Xml(doc, store.getSeller());
          return sendText(res, 200, 'application/xml; charset=utf-8', xml, {
            'Content-Disposition': `attachment; filename="${doc.doc_number}-tt78.xml"`
          });
        }
      }

      if (pathname.startsWith('/api/')) {
        return sendJson(res, 404, { error: `Unknown API route: ${method} ${pathname}` });
      }

      // ---- Static Studio UI ----
      const requested = pathname === '/' ? '/index.html' : pathname;
      const safePath = path.normalize(requested).replace(/^(\.\.(\/|\\|$))+/, '');
      const fullPath = path.join(PUBLIC_DIR, safePath);
      if (fullPath.startsWith(PUBLIC_DIR) && fs.existsSync(fullPath) && fs.statSync(fullPath).isFile()) {
        const ext = path.extname(fullPath).toLowerCase();
        const mime = MIME_TYPES[ext] || 'application/octet-stream';
        const data = fs.readFileSync(fullPath);
        res.writeHead(200, { 'Content-Type': mime, 'Content-Length': data.length });
        return res.end(data);
      }

      sendJson(res, 404, { error: 'Not found' });
    } catch (err) {
      const status = err.message && /invalid|required|exceeds|must be|cannot/i.test(err.message) ? 400 : 500;
      sendJson(res, status, { error: err.message || 'Internal Server Error' });
    }
  });

  return { server, store };
}

// Start directly when executed as main entry point
const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
  const port = Number(process.env.PORT || 4320);
  const host = process.env.HOST || '127.0.0.1';
  const { server } = createVietFlowServer();
  server.listen(port, host, () => {
    console.log(`VietFlow Invoice & VietQR Studio running at http://${host}:${port}`);
  });
}
