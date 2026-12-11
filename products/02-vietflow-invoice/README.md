# VietFlow Invoice & VietQR Studio

**Báo giá, Đề nghị Thanh toán, Sinh mã EMVCo VietQR 100% Offline & Tiền kiểm Hóa đơn Điện tử (Nghị định 123 / Thông tư 78) cho SME, Agency & Hộ Kinh Doanh Việt Nam.**

VietFlow Invoice & VietQR Studio là phần mềm lập hóa đơn, báo giá, theo dõi công nợ và tạo mã thanh toán VietQR **zero-dependency, local-first**, vận hành với chi phí hạ tầng gần như bằng **$0/tháng** (không phụ thuộc API bên thứ ba, bảo mật tuyệt đối dữ liệu tài chính doanh nghiệp).

---

## Tính năng Cốt lõi (Key Capabilities)

- **Native EMVCo / NAPAS 247 VietQR Engine (`src/vietqr.js`)**:
  - Hỗ trợ 28+ ngân hàng Việt Nam (VCB, Techcombank, MBBank, VietinBank, BIDV, ACB, VPBank, TPBank, Sacombank, Agribank, OCB, HDBank, VIB, MSB, SHB, ...).
  - Sinh chuẩn TLV EMVCo MPM + NAPAS AID `A000000727` + `QRIBFTTA`/`QRIBFTTC` + tự động bỏ dấu tiếng Việt an toàn + tính mã kiểm tra **CRC-16/CCITT-FALSE** (`0x1021`).
  - Hỗ trợ **QR Động** (khóa sẵn số tiền còn phải thu & nội dung CK theo số chứng từ) và **QR Tĩnh**, kèm bộ giải mã & xác thực `parseVietQR()` / `verifyVietQRCrc()`.
- **Offline ISO/IEC 18004 Pure-JS SVG QR Renderer (`src/qr-encoder.js`)**:
  - Sinh trực tiếp mã QR vector SVG sắc nét bằng Reed-Solomon GF(256) ngay trên server Node.js — không gửi số tài khoản hay doanh thu khách hàng ra API ngoài.
- **Bộ Tiền kiểm Hóa đơn Điện tử NĐ 123/2020 & TT 78/2021 (`src/vn-tax-validator.js`)**:
  - Kiểm tra **Checksum Mã Số Thuế (MST)** 10 số & chi nhánh 13 số theo thuật toán trọng số `[31, 29, 23, 19, 17, 13, 7, 5, 3]` modulo-11 của Tổng cục Thuế.
  - Kiểm tra định dạng **Ký hiệu hóa đơn TT78** (VD: `1C26TAA`), tính hợp lệ đa thuế suất GTGT (`0%`, `5%`, `8%`, `10%`, `KCT`, `KKKNT`), tỷ giá ngoại tệ, và cảnh báo **thanh toán không dùng tiền mặt (>= 5.000.000 VNĐ)** để bảo vệ khấu trừ thuế GTGT.
  - Tự động đọc số tiền bằng chữ tiếng Việt chuẩn kế toán (`vndToVietnameseWords`).
- **Quản lý Chứng từ & Đối soát Công nợ (`src/store.js`, `src/export.js`)**:
  - Vòng đời `QUOTE` → chuyển đổi 1-click sang `PROFORMA` / `INVOICE` → ghi nhận thanh toán từng phần (`PARTIAL`) / đủ (`PAID`), tự động cập nhật số dư VietQR.
  - Dashboard phân tích tuổi nợ (**Receivables Aging**: Current, 1–30d, 31–60d, 60+d) & tỷ lệ thu hồi.
  - Xuất **In A4 song ngữ VN/EN (Print / Save PDF)** tích hợp sẵn mã VietQR SVG, **XML chuẩn TT78** sẵn sàng đẩy lên MISA / Viettel / EasyInvoice, và **Excel CSV UTF-8 BOM**.
- **Drop-In JavaScript SDK & REST API (`sdk/index.js`, `src/server.js`)**:
  - Dùng trực tiếp các hàm offline (`generateVietQR`, `renderQrSvg`, `validateVietnamMST`, `validateEInvoiceReadiness`, `vndToVietnameseWords`) hoặc kết nối qua `VietFlowClient`.

---

## Khởi chạy Nhanh (Quickstart)

```bash
# 1. Khởi chạy server & giao diện VietFlow Studio
npm start

# 2. Mở trình duyệt tại:
# http://127.0.0.1:4320

# 3. Chạy bộ kiểm thử tự động (8/8 test suites)
npm test
```

*(Tùy chọn bảo mật API cho bản triển khai Cloud SaaS: đặt biến môi trường `VIETFLOW_API_KEY=your-secret` và `PORT=4320`.)*

---

## Ví dụ Tích hợp SDK (Drop-In Usage)

```js
import {
  generateVietQR,
  renderQrSvg,
  validateVietnamMST,
  vndToVietnameseWords
} from 'vietflow-invoice/sdk';

// 1. Sinh mã VietQR động & render SVG offline
const qr = generateVietQR({
  bankBin: 'VCB',
  accountNumber: '1028866998',
  amount: 15400000,
  description: 'Thanh toán HĐ INV-2026-0001'
});
const { svg } = renderQrSvg(qr.payload, { sizePx: 240 });

// 2. Kiểm tra checksum MST Tổng cục Thuế
console.log(validateVietnamMST('0100112437')); // { valid: true, type: 'ENTERPRISE', ... }

// 3. Đọc tiền bằng chữ chuẩn kế toán
console.log(vndToVietnameseWords(15400000)); // "Mười lăm triệu bốn trăm nghìn đồng chẵn."
```

---

## REST API Reference

| Method | Endpoint | Mô tả |
|---|---|---|
| `GET` | `/api/health` | Kiểm tra trạng thái dịch vụ |
| `GET` | `/api/v1/metrics` | Chỉ số doanh thu, công nợ & Receivables Aging |
| `GET` | `/api/v1/banks` | Danh mục 28+ ngân hàng & mã NAPAS BIN |
| `GET/PUT` | `/api/v1/seller` | Đọc / cập nhật hồ sơ doanh nghiệp & tài khoản nhận VietQR |
| `GET/POST` | `/api/v1/customers` | Danh bạ khách hàng (tự động kiểm tra MST) |
| `GET/POST` | `/api/v1/documents` | Danh sách & tạo mới Hóa đơn / Báo giá / Đề nghị TT |
| `GET/PATCH/DELETE` | `/api/v1/documents/:id` | Chi tiết chứng từ (kèm VietQR SVG động) / sửa / xóa |
| `POST` | `/api/v1/documents/:id/convert` | Chuyển đổi 1-click Báo giá → Hóa đơn / Đề nghị TT |
| `POST` | `/api/v1/documents/:id/payments` | Ghi nhận thanh toán từng phần / toàn phần |
| `GET` | `/api/v1/documents/:id/print` | Bản in A4 song ngữ VN/EN tích hợp mã VietQR (Save PDF) |
| `GET` | `/api/v1/documents/:id/xml` | Xuất file XML chuẩn Thông tư 78 |
| `GET` | `/api/v1/documents/export.csv` | Xuất sổ kế toán CSV (UTF-8 BOM cho Excel) |
| `POST` | `/api/v1/vietqr/generate` | Sinh chuỗi EMVCo VietQR + SVG offline |
| `POST` | `/api/v1/vietqr/parse` | Giải mã & xác thực CRC-16 chuỗi VietQR |
| `POST` | `/api/v1/validate/mst` | Kiểm tra checksum MST 10/13 số |
| `POST` | `/api/v1/validate/serial` | Kiểm tra ký hiệu hóa đơn Thông tư 78 |
| `POST` | `/api/v1/validate/einvoice` | Tiền kiểm toàn diện tính sẵn sàng HĐĐT |

---

## Mô hình Thương mại hóa (Monetization)

- **Cloud SaaS**: `149.000 VNĐ/tháng` (SME / Agency — không giới hạn chứng từ, đối soát VietQR & xuất TT78 XML).
- **Lifetime Self-Hosted License**: `790.000 VNĐ` thanh toán 1 lần (chạy nội bộ / VPS riêng, chi phí vận hành `$0/tháng`, 100% bảo mật dữ liệu kế toán).
