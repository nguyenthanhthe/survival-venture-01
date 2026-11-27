import { escapeHtml, formatUsd } from './escape.js';
import type { InvoiceInput } from './types.js';

const INVOICE_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none';";

function buildInvoiceStyles(): string {
  return `
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 32px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      color: #0f172a;
      background: #ffffff;
      font-size: 14px;
      line-height: 1.5;
    }
    .invoice {
      max-width: 820px;
      margin: 0 auto;
      border: 1px solid #cbd5e1;
      border-radius: 10px;
      padding: 32px;
    }
    .header {
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 20px;
      border-bottom: 2px solid #0f172a;
      padding-bottom: 18px;
      margin-bottom: 24px;
      flex-wrap: wrap;
    }
    .brand h1 { margin: 0 0 4px 0; font-size: 22px; }
    .brand p { margin: 0; color: #475569; font-size: 13px; }
    .meta { text-align: right; font-size: 13px; }
    .meta div { margin-bottom: 3px; }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
      gap: 18px;
      margin-bottom: 24px;
    }
    .panel {
      background: #f8fafc;
      border: 1px solid #e2e8f0;
      border-radius: 8px;
      padding: 14px 16px;
    }
    .panel h2 {
      margin: 0 0 8px 0;
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: #475569;
    }
    .panel p { margin: 3px 0; }
    code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 12px;
      background: #f1f5f9;
      padding: 2px 5px;
      border-radius: 4px;
      overflow-wrap: anywhere;
      word-break: break-all;
    }
    table { width: 100%; border-collapse: collapse; margin-bottom: 20px; }
    th, td {
      border: 1px solid #e2e8f0;
      padding: 10px 12px;
      text-align: left;
    }
    th { background: #f8fafc; color: #334155; font-weight: 600; }
    .num { text-align: right; white-space: nowrap; }
    .totals {
      margin-left: auto;
      max-width: 380px;
      border-top: 1px solid #e2e8f0;
      padding-top: 10px;
    }
    .totals-row {
      display: flex;
      justify-content: space-between;
      gap: 16px;
      padding: 5px 0;
      font-size: 14px;
    }
    .totals-row.tax { color: #475569; font-size: 12px; }
    .totals-row.grand {
      border-top: 2px solid #0f172a;
      margin-top: 6px;
      padding-top: 10px;
      font-size: 17px;
      font-weight: 700;
    }
    .footer-note {
      margin-top: 26px;
      padding-top: 14px;
      border-top: 1px solid #e2e8f0;
      color: #475569;
      font-size: 12px;
    }
    @media print {
      @page { size: auto; margin: 14mm; }
      body {
        padding: 0;
        -webkit-print-color-adjust: exact;
        print-color-adjust: exact;
      }
      .invoice { border: none; padding: 0; }
      tr, .panel, .totals, .footer-note {
        break-inside: avoid;
        page-break-inside: avoid;
      }
    }
  `;
}

/**
 * Renders a self-contained, strict-CSP, XSS-escaped, Print-PDF-ready B2B invoice HTML document.
 * Contains ZERO <script> tags and ZERO external URLs.
 */
export function renderInvoiceHtml(input: InvoiceInput): string {
  const safeSeats =
    typeof input?.seats === 'number' && Number.isFinite(input.seats) && input.seats > 0
      ? Math.floor(input.seats)
      : 1;
  const safeAmount =
    typeof input?.amountUsd === 'number' && Number.isFinite(input.amountUsd) && input.amountUsd >= 0
      ? input.amountUsd
      : 0;
  const formattedTotal = formatUsd(safeAmount);
  const tierLabel = input?.tier === 'team' ? 'Team' : 'Pro';
  const seatsLabel = `${safeSeats} ${safeSeats === 1 ? 'seat' : 'seats'}`;

  const buyerCompany = typeof input?.buyerCompany === 'string' ? input.buyerCompany.trim() : '';
  const buyerTaxId = typeof input?.buyerTaxId === 'string' ? input.buyerTaxId.trim() : '';
  const licenseReference =
    typeof input?.licenseReference === 'string' ? input.licenseReference.trim() : '';
  const invoiceNumber = typeof input?.invoiceNumber === 'string' ? input.invoiceNumber : '';
  const issueDate = typeof input?.issueDate === 'string' ? input.issueDate : '';
  const buyerName = typeof input?.buyerName === 'string' ? input.buyerName : '';
  const buyerEmail = typeof input?.buyerEmail === 'string' ? input.buyerEmail : '';
  const productName = typeof input?.productName === 'string' ? input.productName : '';

  const buyerRows: string[] = [`<p><strong>${escapeHtml(buyerName)}</strong></p>`];
  if (buyerCompany) {
    buyerRows.push(`<p>${escapeHtml(buyerCompany)}</p>`);
  }
  buyerRows.push(`<p>${escapeHtml(buyerEmail)}</p>`);
  if (buyerTaxId) {
    buyerRows.push(`<p><strong>Tax ID / VAT / EIN:</strong> ${escapeHtml(buyerTaxId)}</p>`);
  }

  const licensePanelHtml = licenseReference
    ? `
      <div class="panel">
        <h2>License Reference</h2>
        <p><code>${escapeHtml(licenseReference)}</code></p>
        <p>Offline cryptographic license verified locally with zero network egress.</p>
      </div>`
    : `
      <div class="panel">
        <h2>License Terms</h2>
        <p><strong>One-Time Perpetual Offline License</strong></p>
        <p>Verified locally via ECDSA P-256 / Ed25519 WebCrypto or Node 22 crypto with zero recurring SaaS fees.</p>
      </div>`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="${INVOICE_CSP}">
  <title>Invoice ${escapeHtml(invoiceNumber)} — ZeroEgress DevSec Suite</title>
  <style>${buildInvoiceStyles()}</style>
</head>
<body>
  <main class="invoice">
    <header class="header">
      <div class="brand">
        <h1>ZeroEgress DevSec Suite — Self-Serve B2B Invoice</h1>
        <p>100% Client-Side Developer Security, Privacy &amp; CI FinOps Software</p>
      </div>
      <div class="meta">
        <div><strong>Invoice Number:</strong> <code>${escapeHtml(invoiceNumber)}</code></div>
        <div><strong>Issue Date:</strong> ${escapeHtml(issueDate)}</div>
        <div><strong>Currency:</strong> USD</div>
        <div><strong>License Type:</strong> Offline Perpetual</div>
      </div>
    </header>

    <section class="grid">
      <div class="panel">
        <h2>Bill To</h2>
        ${buyerRows.join('\n        ')}
      </div>
      ${licensePanelHtml}
    </section>

    <table>
      <thead>
        <tr>
          <th>Product / Description</th>
          <th>Tier</th>
          <th>Seats</th>
          <th class="num">Amount (USD)</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td>${escapeHtml(productName)} — ${tierLabel} Offline License</td>
          <td>${tierLabel}</td>
          <td>${seatsLabel}</td>
          <td class="num">${escapeHtml(formattedTotal)}</td>
        </tr>
      </tbody>
    </table>

    <section class="totals">
      <div class="totals-row">
        <span>Subtotal (USD)</span>
        <span>${escapeHtml(formattedTotal)}</span>
      </div>
      <div class="totals-row tax">
        <span>Tax / VAT (Collected by Merchant of Record at checkout where applicable)</span>
        <span>$0.00</span>
      </div>
      <div class="totals-row grand">
        <span>Total (USD)</span>
        <span>${escapeHtml(formattedTotal)}</span>
      </div>
    </section>

    <footer class="footer-note">
      <strong>Zero-Egress Accounting Notice:</strong> This invoice was generated 100% locally in your browser with zero network egress. Official tax/VAT payment receipts are issued by our Merchant of Record (Polar.sh, Creem, or Gumroad) upon checkout completion; this self-serve document serves as a printable B2B procurement and expense reimbursement copy.
    </footer>
  </main>
</body>
</html>
`;
}
