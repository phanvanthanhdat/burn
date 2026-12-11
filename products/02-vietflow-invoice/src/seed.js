// Realistic Vietnamese SME Seed Data (all MSTs verified against GDT modulo-11 checksum)

import { computeMstCheckDigit } from './vn-tax-validator.js';

function makeValidMst(prefix9) {
  const check = computeMstCheckDigit(prefix9);
  if (check === null) throw new Error(`Prefix ${prefix9} cannot form a valid MST`);
  return `${prefix9}${check}`;
}

export function createSeedState() {
  const sellerMst = makeValidMst('031782451'); // Valid 10-digit synthetic SME MST
  const client1Mst = makeValidMst('010924812');
  const client2Mst = makeValidMst('031568923');
  const client3Mst = makeValidMst('040198245');

  return {
    version: '1.0.0',
    counters: {
      QUOTE: 2,
      PROFORMA: 1,
      INVOICE: 3
    },
    seller: {
      company_name: 'CÔNG TY TNHH GIẢI PHÁP CÔNG NGHỆ VIỆT FLOW',
      mst: sellerMst,
      address: 'Tầng 8, 128 Nguyễn Thị Minh Khai, Quận 3, TP. Hồ Chí Minh',
      email: 'ketoan@vietflow.vn',
      phone: '028 3899 6868',
      default_serial: '1C26TAA',
      bank_bin: '970436',
      bank_name: 'Vietcombank - CN TP.HCM',
      bank_account: '1028866998',
      bank_account_name: 'CONG TY TNHH GIAI PHAP CONG NGHE VIET FLOW'
    },
    customers: [
      {
        id: 'cust-001',
        name: 'Công ty CP Thương Mại & Dịch Vụ Minh Khang',
        mst: client1Mst,
        address: '45 Lý Thường Kiệt, Quận Hoàn Kiếm, Hà Nội',
        email: 'ap@minhkhangcorp.vn',
        phone: '0904 888 123',
        is_company: true,
        created_at: '2026-11-01T08:00:00.000Z'
      },
      {
        id: 'cust-002',
        name: 'Công ty TNHH Nội Thất Sáng Tạo Phương Nam',
        mst: client2Mst,
        address: '210 Điện Biên Phủ, Quận Bình Thạnh, TP. Hồ Chí Minh',
        email: 'billing@phuongnamdecor.vn',
        phone: '0918 552 779',
        is_company: true,
        created_at: '2026-11-10T09:30:00.000Z'
      },
      {
        id: 'cust-003',
        name: 'Công ty TNHH Logistics Hải Âu Miền Trung',
        mst: client3Mst,
        address: '88 Nguyễn Văn Linh, Quận Hải Châu, Đà Nẵng',
        email: 'finance@haiaulogistics.vn',
        phone: '0905 712 440',
        is_company: true,
        created_at: '2026-11-15T10:00:00.000Z'
      }
    ],
    catalog: [
      {
        id: 'cat-001',
        name: 'Thiết kế & Phát triển Website Doanh Nghiệp (Responsive + SEO)',
        unit: 'Gói',
        unit_price: 25000000,
        vat_rate: '8'
      },
      {
        id: 'cat-002',
        name: 'Dịch vụ Vận hành & Bảo trì Hạ tầng Cloud (Theo tháng)',
        unit: 'Tháng',
        unit_price: 4500000,
        vat_rate: '8'
      },
      {
        id: 'cat-003',
        name: 'Bản quyền Phần mềm Quản trị Doanh Nghiệp (Không chịu thuế GTGT)',
        unit: 'License',
        unit_price: 18000000,
        vat_rate: 'KCT'
      },
      {
        id: 'cat-004',
        name: 'Tư vấn Chuyển đổi số & Đào tạo Nhân sự',
        unit: 'Buổi',
        unit_price: 6000000,
        vat_rate: '10'
      }
    ],
    documents: [
      {
        id: 'doc-001',
        doc_number: 'INV-2026-0001',
        doc_type: 'INVOICE',
        serial: '1C26TAA',
        status: 'PAID',
        issue_date: '2026-11-05',
        due_date: '2026-11-20',
        currency: 'VND',
        exchange_rate: 1,
        payment_method: 'CK',
        buyer: {
          id: 'cust-001',
          name: 'Công ty CP Thương Mại & Dịch Vụ Minh Khang',
          mst: client1Mst,
          address: '45 Lý Thường Kiệt, Quận Hoàn Kiếm, Hà Nội',
          is_company: true
        },
        items: [
          {
            name: 'Thiết kế & Phát triển Website Doanh Nghiệp (Responsive + SEO)',
            unit: 'Gói',
            quantity: 1,
            unit_price: 25000000,
            discount_rate: 0,
            vat_rate: '8'
          },
          {
            name: 'Bản quyền Phần mềm Quản trị Doanh Nghiệp (Không chịu thuế GTGT)',
            unit: 'License',
            quantity: 1,
            unit_price: 18000000,
            discount_rate: 0,
            vat_rate: 'KCT'
          }
        ],
        payments: [
          {
            id: 'pay-001',
            amount: 45000000,
            paid_at: '2026-11-12',
            method: 'VIETQR',
            reference: 'FT26316891204',
            note: 'Chuyển khoản đủ qua VietQR VCB'
          }
        ],
        notes: 'Đã đối soát sao kê Vietcombank và xuất HĐĐT.',
        created_at: '2026-11-05T08:30:00.000Z',
        updated_at: '2026-11-12T10:15:00.000Z'
      },
      {
        id: 'doc-002',
        doc_number: 'INV-2026-0002',
        doc_type: 'INVOICE',
        serial: '1C26TAA',
        status: 'PARTIAL',
        issue_date: '2026-11-18',
        due_date: '2026-12-10',
        currency: 'VND',
        exchange_rate: 1,
        payment_method: 'CK',
        buyer: {
          id: 'cust-002',
          name: 'Công ty TNHH Nội Thất Sáng Tạo Phương Nam',
          mst: client2Mst,
          address: '210 Điện Biên Phủ, Quận Bình Thạnh, TP. Hồ Chí Minh',
          is_company: true
        },
        items: [
          {
            name: 'Thiết kế & Phát triển Website Doanh Nghiệp (Responsive + SEO)',
            unit: 'Gói',
            quantity: 1,
            unit_price: 30000000,
            discount_rate: 5,
            vat_rate: '8'
          },
          {
            name: 'Dịch vụ Vận hành & Bảo trì Hạ tầng Cloud (Theo tháng)',
            unit: 'Tháng',
            quantity: 3,
            unit_price: 4500000,
            discount_rate: 0,
            vat_rate: '8'
          }
        ],
        payments: [
          {
            id: 'pay-002',
            amount: 20000000,
            paid_at: '2026-11-20',
            method: 'VIETQR',
            reference: 'FT26324001928',
            note: 'Thanh toán đợt 1 (tạm ứng triển khai)'
          }
        ],
        notes: 'Thanh toán đợt 2 sau khi nghiệm thu UAT.',
        created_at: '2026-11-18T09:00:00.000Z',
        updated_at: '2026-11-20T14:20:00.000Z'
      },
      {
        id: 'doc-003',
        doc_number: 'INV-2026-0003',
        doc_type: 'INVOICE',
        serial: '1C26TAA',
        status: 'SENT',
        issue_date: '2026-11-01',
        due_date: '2026-11-22',
        currency: 'VND',
        exchange_rate: 1,
        payment_method: 'CK',
        buyer: {
          id: 'cust-003',
          name: 'Công ty TNHH Logistics Hải Âu Miền Trung',
          mst: client3Mst,
          address: '88 Nguyễn Văn Linh, Quận Hải Châu, Đà Nẵng',
          is_company: true
        },
        items: [
          {
            name: 'Tư vấn Chuyển đổi số & Đào tạo Nhân sự',
            unit: 'Buổi',
            quantity: 3,
            unit_price: 6000000,
            discount_rate: 0,
            vat_rate: '10'
          }
        ],
        payments: [],
        notes: 'Đề nghị thanh toán qua mã VietQR đính kèm.',
        created_at: '2026-11-01T11:00:00.000Z',
        updated_at: '2026-11-01T11:00:00.000Z'
      },
      {
        id: 'doc-004',
        doc_number: 'BG-2026-0001',
        doc_type: 'QUOTE',
        serial: '1C26TAA',
        status: 'SENT',
        issue_date: '2026-12-01',
        due_date: '2026-12-15',
        currency: 'VND',
        exchange_rate: 1,
        payment_method: 'CK',
        buyer: {
          id: 'cust-001',
          name: 'Công ty CP Thương Mại & Dịch Vụ Minh Khang',
          mst: client1Mst,
          address: '45 Lý Thường Kiệt, Quận Hoàn Kiếm, Hà Nội',
          is_company: true
        },
        items: [
          {
            name: 'Dịch vụ Vận hành & Bảo trì Hạ tầng Cloud (Theo tháng)',
            unit: 'Tháng',
            quantity: 12,
            unit_price: 4500000,
            discount_rate: 10,
            vat_rate: '8'
          }
        ],
        payments: [],
        notes: 'Báo giá gói bảo trì ưu đãi 12 tháng giảm 10%.',
        created_at: '2026-12-01T08:00:00.000Z',
        updated_at: '2026-12-01T08:00:00.000Z'
      }
    ]
  };
}
