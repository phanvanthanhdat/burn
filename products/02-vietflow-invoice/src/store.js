// Local-First Atomic JSON Persistence Store, Document Lifecycle, Payment Reconciliation & Aging Analytics

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { calculateInvoiceTotals, validateEInvoiceReadiness, validateVietnamMST } from './vn-tax-validator.js';
import { createSeedState } from './seed.js';

const PREFIX_MAP = {
  QUOTE: 'BG',
  PROFORMA: 'DNTT',
  INVOICE: 'INV'
};

function todayIso() {
  return new Date().toISOString().slice(0, 10);
}

function addDaysIso(dateStr, days) {
  const d = new Date(`${dateStr}T00:00:00Z`);
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString().slice(0, 10);
}

function daysBetween(dateA, dateB) {
  const a = new Date(`${dateA}T00:00:00Z`).getTime();
  const b = new Date(`${dateB}T00:00:00Z`).getTime();
  return Math.floor((b - a) / 86_400_000);
}

export class VietFlowStore {
  constructor(dataFilePath) {
    this.dataFilePath = dataFilePath;
    this.state = null;
    this.load();
  }

  load() {
    if (fs.existsSync(this.dataFilePath)) {
      const raw = fs.readFileSync(this.dataFilePath, 'utf8');
      this.state = JSON.parse(raw);
      // Re-hydrate derived fields in case formulas evolved
      this.state.documents = (this.state.documents || []).map((doc) => this._hydrateDocument(doc));
    } else {
      const seed = createSeedState();
      this.state = seed;
      this.state.documents = this.state.documents.map((doc) => this._hydrateDocument(doc));
      this.save();
    }
  }

  save() {
    const dir = path.dirname(this.dataFilePath);
    fs.mkdirSync(dir, { recursive: true });
    const tmp = `${this.dataFilePath}.tmp-${process.pid}-${Date.now()}`;
    fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), 'utf8');
    fs.renameSync(tmp, this.dataFilePath);
  }

  _hydrateDocument(doc) {
    const currency = (doc.currency || 'VND').toUpperCase();
    const calc = calculateInvoiceTotals(doc.items || [], currency);
    const payments = Array.isArray(doc.payments) ? doc.payments : [];
    const paidAmount = payments.reduce((sum, p) => sum + Number(p.amount || 0), 0);
    const balanceDue = Math.max(0, calc.grand_total - paidAmount);

    let status = doc.status || 'DRAFT';
    if (status !== 'VOID') {
      if (paidAmount >= calc.grand_total && calc.grand_total > 0) {
        status = 'PAID';
      } else if (paidAmount > 0 && paidAmount < calc.grand_total) {
        status = 'PARTIAL';
      }
    }

    const hydrated = {
      ...doc,
      currency,
      exchange_rate: Number(doc.exchange_rate || 1),
      payment_method: (doc.payment_method || 'CK').toUpperCase(),
      items: calc.items,
      subtotal: calc.subtotal,
      total_discount: calc.total_discount,
      total_tax: calc.total_tax,
      grand_total: calc.grand_total,
      vat_breakdown: calc.vat_breakdown,
      amount_in_words: calc.amount_in_words,
      payments,
      paid_amount: paidAmount,
      balance_due: balanceDue,
      status
    };

    hydrated.einvoice_validation = validateEInvoiceReadiness(hydrated, this.state.seller);
    return hydrated;
  }

  _nextDocNumber(docType) {
    const type = PREFIX_MAP[docType] ? docType : 'INVOICE';
    this.state.counters[type] = (this.state.counters[type] || 0) + 1;
    const year = new Date().getFullYear();
    const seq = String(this.state.counters[type]).padStart(4, '0');
    return `${PREFIX_MAP[type]}-${year}-${seq}`;
  }

  getSeller() {
    return this.state.seller;
  }

  updateSeller(patch) {
    const allowed = [
      'company_name',
      'mst',
      'address',
      'email',
      'phone',
      'default_serial',
      'bank_bin',
      'bank_name',
      'bank_account',
      'bank_account_name'
    ];
    for (const key of allowed) {
      if (patch[key] !== undefined) {
        this.state.seller[key] = typeof patch[key] === 'string' ? patch[key].trim() : patch[key];
      }
    }
    this.state.documents = this.state.documents.map((doc) => this._hydrateDocument(doc));
    this.save();
    return this.state.seller;
  }

  listCustomers(search = '') {
    const q = String(search || '').trim().toLowerCase();
    return this.state.customers.filter((c) => {
      if (!q) return true;
      return (
        c.name.toLowerCase().includes(q) ||
        (c.mst || '').toLowerCase().includes(q) ||
        (c.email || '').toLowerCase().includes(q)
      );
    });
  }

  createCustomer(input) {
    if (!input?.name || !String(input.name).trim()) {
      throw new Error('Customer name is required.');
    }
    if (input.mst && String(input.mst).trim()) {
      const check = validateVietnamMST(String(input.mst));
      if (!check.valid) {
        throw new Error(`Invalid customer MST: ${check.error}`);
      }
      input.mst = check.normalized;
    }
    const customer = {
      id: `cust-${crypto.randomBytes(4).toString('hex')}`,
      name: String(input.name).trim(),
      mst: String(input.mst || '').trim(),
      address: String(input.address || '').trim(),
      email: String(input.email || '').trim(),
      phone: String(input.phone || '').trim(),
      is_company: input.is_company !== false,
      created_at: new Date().toISOString()
    };
    this.state.customers.unshift(customer);
    this.save();
    return customer;
  }

  deleteCustomer(id) {
    const idx = this.state.customers.findIndex((c) => c.id === id);
    if (idx === -1) return false;
    this.state.customers.splice(idx, 1);
    this.save();
    return true;
  }

  listCatalog() {
    return this.state.catalog;
  }

  createCatalogItem(input) {
    if (!input?.name || !String(input.name).trim()) {
      throw new Error('Catalog item name is required.');
    }
    const item = {
      id: `cat-${crypto.randomBytes(4).toString('hex')}`,
      name: String(input.name).trim(),
      unit: String(input.unit || 'Gói').trim(),
      unit_price: Number(input.unit_price || 0),
      vat_rate: String(input.vat_rate ?? '8').trim()
    };
    this.state.catalog.unshift(item);
    this.save();
    return item;
  }

  listDocuments(filters = {}) {
    const today = filters.asOfDate || todayIso();
    let list = this.state.documents.map((doc) => {
      const isOverdue =
        doc.doc_type !== 'QUOTE' &&
        doc.status !== 'PAID' &&
        doc.status !== 'VOID' &&
        doc.balance_due > 0 &&
        doc.due_date &&
        doc.due_date < today;
      return {
        ...doc,
        is_overdue: Boolean(isOverdue),
        overdue_days: isOverdue ? daysBetween(doc.due_date, today) : 0
      };
    });

    if (filters.doc_type) {
      const t = String(filters.doc_type).toUpperCase();
      list = list.filter((d) => d.doc_type === t);
    }
    if (filters.status) {
      const s = String(filters.status).toUpperCase();
      if (s === 'OVERDUE') {
        list = list.filter((d) => d.is_overdue);
      } else {
        list = list.filter((d) => d.status === s);
      }
    }
    if (filters.search) {
      const q = String(filters.search).trim().toLowerCase();
      list = list.filter(
        (d) =>
          d.doc_number.toLowerCase().includes(q) ||
          (d.buyer?.name || '').toLowerCase().includes(q) ||
          (d.buyer?.mst || '').toLowerCase().includes(q)
      );
    }
    return list;
  }

  getDocument(id) {
    const found = this.listDocuments().find((d) => d.id === id);
    return found || null;
  }

  createDocument(input) {
    const docType = ['QUOTE', 'PROFORMA', 'INVOICE'].includes(String(input.doc_type || '').toUpperCase())
      ? String(input.doc_type).toUpperCase()
      : 'INVOICE';
    if (!Array.isArray(input.items) || input.items.length === 0) {
      throw new Error('At least one line item is required.');
    }

    const issueDate = input.issue_date || todayIso();
    const dueDate = input.due_date || addDaysIso(issueDate, 14);
    const now = new Date().toISOString();

    const doc = this._hydrateDocument({
      id: `doc-${crypto.randomBytes(4).toString('hex')}`,
      doc_number: input.doc_number ? String(input.doc_number).trim() : this._nextDocNumber(docType),
      doc_type: docType,
      serial: input.serial || this.state.seller.default_serial || '1C26TAA',
      status: input.status || 'DRAFT',
      issue_date: issueDate,
      due_date: dueDate,
      currency: input.currency || 'VND',
      exchange_rate: Number(input.exchange_rate || 1),
      payment_method: input.payment_method || 'CK',
      buyer: {
        id: input.buyer?.id || null,
        name: String(input.buyer?.name || '').trim(),
        mst: String(input.buyer?.mst || '').trim(),
        address: String(input.buyer?.address || '').trim(),
        email: String(input.buyer?.email || '').trim(),
        is_company: input.buyer?.is_company !== false
      },
      items: input.items,
      payments: [],
      notes: String(input.notes || '').trim(),
      created_at: now,
      updated_at: now
    });

    this.state.documents.unshift(doc);
    this.save();
    return this.getDocument(doc.id);
  }

  updateDocument(id, patch) {
    const idx = this.state.documents.findIndex((d) => d.id === id);
    if (idx === -1) return null;
    const current = this.state.documents[idx];
    const merged = {
      ...current,
      ...patch,
      id: current.id,
      doc_number: patch.doc_number || current.doc_number,
      buyer: patch.buyer ? { ...current.buyer, ...patch.buyer } : current.buyer,
      payments: current.payments,
      updated_at: new Date().toISOString()
    };
    this.state.documents[idx] = this._hydrateDocument(merged);
    this.save();
    return this.getDocument(id);
  }

  deleteDocument(id) {
    const idx = this.state.documents.findIndex((d) => d.id === id);
    if (idx === -1) return false;
    this.state.documents.splice(idx, 1);
    this.save();
    return true;
  }

  /**
   * 1-Click conversion from QUOTE/PROFORMA to INVOICE or PROFORMA.
   */
  convertDocument(id, targetType = 'INVOICE') {
    const source = this.state.documents.find((d) => d.id === id);
    if (!source) return null;
    const target = ['PROFORMA', 'INVOICE'].includes(String(targetType).toUpperCase())
      ? String(targetType).toUpperCase()
      : 'INVOICE';

    const issueDate = todayIso();
    const created = this.createDocument({
      doc_type: target,
      serial: source.serial || this.state.seller.default_serial,
      status: 'SENT',
      issue_date: issueDate,
      due_date: addDaysIso(issueDate, 14),
      currency: source.currency,
      exchange_rate: source.exchange_rate,
      payment_method: source.payment_method,
      buyer: source.buyer,
      items: source.items.map((item) => ({
        name: item.name,
        unit: item.unit,
        quantity: item.quantity,
        unit_price: item.unit_price,
        discount_rate: item.discount_rate,
        vat_rate: item.vat_rate
      })),
      notes: `${source.notes ? `${source.notes} ` : ''}(Chuyển đổi từ ${source.doc_number})`.trim()
    });
    return created;
  }

  /**
   * Record a partial or full bank transfer / VietQR payment against a document.
   */
  recordPayment(id, paymentInput) {
    const idx = this.state.documents.findIndex((d) => d.id === id);
    if (idx === -1) return null;
    const doc = this.state.documents[idx];
    if (doc.status === 'VOID') {
      throw new Error('Cannot record payment on a VOID document.');
    }
    const amount = Number(paymentInput?.amount);
    if (!Number.isFinite(amount) || amount <= 0) {
      throw new Error('Payment amount must be a positive number.');
    }

    const payment = {
      id: `pay-${crypto.randomBytes(4).toString('hex')}`,
      amount,
      paid_at: paymentInput.paid_at || todayIso(),
      method: String(paymentInput.method || 'VIETQR').toUpperCase(),
      reference: String(paymentInput.reference || '').trim(),
      note: String(paymentInput.note || '').trim(),
      recorded_at: new Date().toISOString()
    };

    const updated = {
      ...doc,
      payments: [...(doc.payments || []), payment],
      updated_at: new Date().toISOString()
    };
    this.state.documents[idx] = this._hydrateDocument(updated);
    this.save();
    return this.getDocument(id);
  }

  getMetrics(asOfDate = todayIso()) {
    const docs = this.listDocuments({ asOfDate });
    const billable = docs.filter((d) => d.doc_type !== 'QUOTE' && d.status !== 'VOID');
    const quotes = docs.filter((d) => d.doc_type === 'QUOTE' && d.status !== 'VOID');

    const toVnd = (doc, val) => (doc.currency === 'VND' ? val : Math.round(val * (doc.exchange_rate || 1)));

    let totalInvoicedVnd = 0;
    let totalCollectedVnd = 0;
    let totalOutstandingVnd = 0;
    let totalOverdueVnd = 0;
    let totalVatVnd = 0;
    let einvoiceReadyCount = 0;

    const aging = {
      current: 0,
      days_1_30: 0,
      days_31_60: 0,
      days_61_plus: 0
    };

    for (const d of billable) {
      const grandVnd = toVnd(d, d.grand_total);
      const paidVnd = toVnd(d, d.paid_amount);
      const balVnd = toVnd(d, d.balance_due);
      const vatVnd = toVnd(d, d.total_tax);

      totalInvoicedVnd += grandVnd;
      totalCollectedVnd += paidVnd;
      totalOutstandingVnd += balVnd;
      totalVatVnd += vatVnd;
      if (d.einvoice_validation?.ready_for_einvoice) einvoiceReadyCount++;

      if (balVnd > 0) {
        if (!d.is_overdue) {
          aging.current += balVnd;
        } else {
          totalOverdueVnd += balVnd;
          if (d.overdue_days <= 30) aging.days_1_30 += balVnd;
          else if (d.overdue_days <= 60) aging.days_31_60 += balVnd;
          else aging.days_61_plus += balVnd;
        }
      }
    }

    const quotePipelineVnd = quotes.reduce((sum, q) => sum + toVnd(q, q.grand_total), 0);
    const collectionRate = totalInvoicedVnd > 0 ? Math.round((totalCollectedVnd / totalInvoicedVnd) * 1000) / 10 : 0;

    return {
      as_of_date: asOfDate,
      counts: {
        total_documents: docs.length,
        invoices_and_proforma: billable.length,
        quotes: quotes.length,
        overdue_count: billable.filter((d) => d.is_overdue).length,
        paid_count: billable.filter((d) => d.status === 'PAID').length,
        einvoice_ready_count: einvoiceReadyCount,
        customers_count: this.state.customers.length
      },
      financials_vnd: {
        total_invoiced: totalInvoicedVnd,
        total_collected: totalCollectedVnd,
        total_outstanding: totalOutstandingVnd,
        total_overdue: totalOverdueVnd,
        total_vat: totalVatVnd,
        quote_pipeline: quotePipelineVnd,
        collection_rate_pct: collectionRate
      },
      aging_vnd: aging
    };
  }
}
