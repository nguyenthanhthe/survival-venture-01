import React, { useState } from 'react';
import {
  buildInvoiceDefaults,
  DEFAULT_COMMERCIAL_ORIGIN,
  FREE_TIER_SPEC,
  getCheckoutUrl,
  PRICING_COMPARISON_ROWS,
  PRICING_TIER_LIST,
  type CommerceConfig,
  type CommerceSku,
} from '@suite/config';
import { renderInvoiceHtml } from '@suite/reporters';
import { downloadTextFile } from '../lib/download';
import { CiRoiCalculator } from '../components/CiRoiCalculator';

export interface PricingPageProps {
  commerce: CommerceConfig;
  onOpenLicenseModal: () => void;
}

const SIMPLE_EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

export function PricingPage({ commerce, onOpenLicenseModal }: PricingPageProps) {
  const [selectedSku, setSelectedSku] = useState<CommerceSku>('suitePro');
  const [buyerName, setBuyerName] = useState('');
  const [buyerEmail, setBuyerEmail] = useState('');
  const [buyerCompany, setBuyerCompany] = useState('');
  const [buyerTaxId, setBuyerTaxId] = useState('');
  const [licenseRef, setLicenseRef] = useState('');
  const [invoiceError, setInvoiceError] = useState('');
  const [invoiceHtml, setInvoiceHtml] = useState('');
  const [invoiceMeta, setInvoiceMeta] = useState<{
    invoiceNumber: string;
    buyerName: string;
    buyerEmail: string;
    productName: string;
    amountUsd: number;
  } | null>(null);

  const isCommercial = commerce.mode === 'commercial';

  const handleGenerateInvoice = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedName = buyerName.trim();
    const trimmedEmail = buyerEmail.trim();

    if (trimmedName.length === 0) {
      setInvoiceError('Please enter a valid buyer name before generating an invoice.');
      setInvoiceHtml('');
      setInvoiceMeta(null);
      return;
    }
    if (!SIMPLE_EMAIL_RE.test(trimmedEmail)) {
      setInvoiceError('Please enter a valid buyer email address (e.g., billing@acme.example).');
      setInvoiceHtml('');
      setInvoiceMeta(null);
      return;
    }

    setInvoiceError('');
    const defaults = buildInvoiceDefaults(selectedSku, {
      buyerName: trimmedName,
      buyerEmail: trimmedEmail,
      buyerCompany: buyerCompany.trim() || undefined,
      buyerTaxId: buyerTaxId.trim() || undefined,
      licenseReference: licenseRef.trim() || undefined,
    });
    const html = renderInvoiceHtml(defaults);
    setInvoiceHtml(html);
    setInvoiceMeta({
      invoiceNumber: defaults.invoiceNumber,
      buyerName: defaults.buyerName,
      buyerEmail: defaults.buyerEmail,
      productName: defaults.productName,
      amountUsd: defaults.amountUsd,
    });
  };

  return (
    <div className="space-y-10">
      <section className="space-y-3">
        <h1 className="text-2xl sm:text-3xl font-extrabold text-white">
          Transparent Free &amp; One-Time Perpetual Pro/Team Licensing
        </h1>
        <p className="text-sm text-slate-300 max-w-3xl">
          No recurring SaaS subscriptions, no cloud telemetry, and no license server phone-home. Every paid
          license is verified 100% offline via WebCrypto ECDSA P-256 (<code>ZS1.*</code>) or Ed25519 (
          <code>ZS1E.*</code>).
        </p>
        {isCommercial ? (
          <div className="rounded-lg border border-cyan-700/50 bg-cyan-950/40 p-3.5 text-xs text-cyan-100 flex flex-wrap items-center justify-between gap-3">
            <div>
              <strong>Instant Automated Fulfillment:</strong> Every Pro &amp; Team purchase immediately delivers a
              cryptographically signed offline <code>ZS1.*</code> perpetual license key (no subscriptions, works
              in air-gapped CI &amp; offline browsers).
            </div>
            <a
              href="#b2b-invoice"
              className="px-3 py-1.5 rounded-md border border-cyan-500/60 bg-cyan-900/60 hover:bg-cyan-800/70 text-cyan-100 font-semibold whitespace-nowrap"
            >
              Need an Expense Invoice? ↓
            </a>
          </div>
        ) : (
          <div className="rounded-lg border border-emerald-700/50 bg-emerald-950/40 p-3.5 text-xs text-emerald-200 flex flex-wrap items-center justify-between gap-3">
            <div>
              <strong>OSS Demo Track (GitHub Pages):</strong> This deployment hosts open-source tools,
              interactive Demo Pro preview, and{' '}
              <a
                href={commerce.sponsorsUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="underline font-semibold"
              >
                GitHub Sponsors
              </a>
              . Commercial licensing runs exclusively on our Cloudflare Pages storefront.
            </div>
            <a
              href={`${DEFAULT_COMMERCIAL_ORIGIN}/pricing/`}
              target="_blank"
              rel="noopener noreferrer"
              className="px-3 py-1.5 rounded-md border border-cyan-500/60 bg-cyan-950/70 hover:bg-cyan-900/80 text-cyan-200 font-semibold whitespace-nowrap"
            >
              Open Commercial Storefront ↗
            </a>
          </div>
        )}
      </section>

      <section data-testid="pricing-grid" className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
        <div className="rounded-xl border border-slate-700 bg-slate-900/70 p-5 flex flex-col justify-between space-y-4">
          <div className="space-y-2">
            <div className="text-xs font-semibold uppercase tracking-wide text-emerald-400">
              Free Forever (MIT)
            </div>
            <h2 className="text-lg font-bold text-white">{FREE_TIER_SPEC.productName}</h2>
            <div className="text-3xl font-extrabold text-white">$0</div>
            <p className="text-xs text-slate-300">{FREE_TIER_SPEC.summary}</p>
            <ul className="space-y-1.5 text-xs text-slate-300 pt-2">
              {FREE_TIER_SPEC.highlights.map((item) => (
                <li key={item}>• {item}</li>
              ))}
            </ul>
          </div>
          <button
            type="button"
            onClick={onOpenLicenseModal}
            className="w-full py-2 px-3 rounded-lg border border-slate-600 bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-white cursor-pointer"
          >
            Try Offline Demo Pro Key
          </button>
        </div>

        {PRICING_TIER_LIST.map((tier) => {
          const checkoutUrl = getCheckoutUrl(commerce, tier.sku);
          return (
            <div
              key={tier.sku}
              className={`rounded-xl border p-5 flex flex-col justify-between space-y-4 ${
                tier.recommended
                  ? 'border-cyan-500/70 bg-cyan-950/20'
                  : 'border-slate-800 bg-slate-900/70'
              }`}
            >
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold uppercase tracking-wide text-cyan-300">
                    {tier.label}
                  </span>
                  {tier.recommended && (
                    <span className="px-2 py-0.5 rounded-full bg-cyan-600 text-white text-[10px] font-bold">
                      Best Value
                    </span>
                  )}
                </div>
                <h2 className="text-lg font-bold text-white">{tier.productName}</h2>
                <div className="flex items-baseline gap-2">
                  <span className="text-3xl font-extrabold text-white">${tier.priceUsd}</span>
                  <span className="text-xs text-slate-400">one-time perpetual · {tier.seats} seat(s)</span>
                </div>
                <p className="text-xs text-slate-300">{tier.summary}</p>
                <ul className="space-y-1.5 text-xs text-slate-300 pt-2">
                  {tier.highlights.map((item) => (
                    <li key={item}>• {item}</li>
                  ))}
                </ul>
              </div>

              <div className="space-y-2">
                {isCommercial ? (
                  checkoutUrl ? (
                    <a
                      href={checkoutUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="block w-full text-center py-2 px-3 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold"
                    >
                      Purchase {tier.productName} (${tier.priceUsd})
                    </a>
                  ) : (
                    <a
                      href={commerce.proRequestIssueUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="block w-full text-center py-2 px-3 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold"
                    >
                      Request Pro / Team License Key
                    </a>
                  )
                ) : (
                  <a
                    href={commerce.sponsorsUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="block w-full text-center py-2 px-3 rounded-lg bg-emerald-700 hover:bg-emerald-600 text-white text-xs font-semibold"
                  >
                    Sponsor Open Source on GitHub
                  </a>
                )}
                <button
                  type="button"
                  onClick={onOpenLicenseModal}
                  className="w-full py-1.5 px-3 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 text-xs text-slate-300 cursor-pointer"
                >
                  Activate Offline License Key
                </button>
              </div>
            </div>
          );
        })}
      </section>

      <div id="roi-calculator">
        <CiRoiCalculator />
      </div>

      <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 overflow-x-auto">
        <h2 className="text-lg font-bold text-white mb-3">Feature Comparison</h2>
        <table className="w-full text-left text-xs border-collapse">
          <thead>
            <tr className="border-b border-slate-800 text-slate-400">
              <th className="py-2 pr-4">Capability</th>
              <th className="py-2 pr-4">Free</th>
              <th className="py-2 pr-4">Pro</th>
              <th className="py-2">Team (10 Seats)</th>
            </tr>
          </thead>
          <tbody>
            {PRICING_COMPARISON_ROWS.map((row) => (
              <tr key={row.capability} className="border-b border-slate-800/60 text-slate-200">
                <td className="py-2 pr-4 font-medium">{row.capability}</td>
                <td className="py-2 pr-4 text-slate-400">{row.free}</td>
                <td className="py-2 pr-4 text-emerald-300">{row.pro}</td>
                <td className="py-2 text-cyan-300">{row.team}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section id="b2b-invoice" className="rounded-xl border border-slate-800 bg-slate-900/70 p-6 space-y-5">
        <div>
          <h2 className="text-xl font-bold text-white">Self-Serve B2B Printable Invoice Generator</h2>
          <p className="text-xs text-slate-400 mt-1">
            Generates a self-contained, XSS-escaped HTML / Print-PDF accounting invoice 100% locally in your browser (zero data leaves your device).
          </p>
        </div>

        <form
          data-testid="invoice-form"
          onSubmit={handleGenerateInvoice}
          noValidate
          className="grid grid-cols-1 md:grid-cols-2 gap-4"
        >
          <div>
            <label htmlFor="invoice-sku" className="block text-xs font-medium text-slate-300 mb-1">
              License SKU
            </label>
            <select
              id="invoice-sku"
              value={selectedSku}
              onChange={(e) => setSelectedSku(e.target.value as CommerceSku)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            >
              {PRICING_TIER_LIST.map((t) => (
                <option key={t.sku} value={t.sku}>
                  {t.productName} (${t.priceUsd} · {t.seats} seat{t.seats > 1 ? 's' : ''})
                </option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="invoice-buyer-name" className="block text-xs font-medium text-slate-300 mb-1">
              Buyer Name *
            </label>
            <input
              id="invoice-buyer-name"
              data-testid="invoice-buyer-name"
              type="text"
              value={buyerName}
              onChange={(e) => setBuyerName(e.target.value)}
              placeholder="Jane Doe"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            />
          </div>

          <div>
            <label htmlFor="invoice-buyer-email" className="block text-xs font-medium text-slate-300 mb-1">
              Buyer Email *
            </label>
            <input
              id="invoice-buyer-email"
              data-testid="invoice-buyer-email"
              type="email"
              value={buyerEmail}
              onChange={(e) => setBuyerEmail(e.target.value)}
              placeholder="finance@acme.example"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            />
          </div>

          <div>
            <label htmlFor="invoice-company" className="block text-xs font-medium text-slate-300 mb-1">
              Company / Organization (optional)
            </label>
            <input
              id="invoice-company"
              type="text"
              value={buyerCompany}
              onChange={(e) => setBuyerCompany(e.target.value)}
              placeholder="Acme Corp"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            />
          </div>

          <div>
            <label htmlFor="invoice-tax-id" className="block text-xs font-medium text-slate-300 mb-1">
              VAT / Tax ID (optional)
            </label>
            <input
              id="invoice-tax-id"
              type="text"
              value={buyerTaxId}
              onChange={(e) => setBuyerTaxId(e.target.value)}
              placeholder="US-12-3456789"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            />
          </div>

          <div>
            <label htmlFor="invoice-ref" className="block text-xs font-medium text-slate-300 mb-1">
              PO / License Reference (optional)
            </label>
            <input
              id="invoice-ref"
              type="text"
              value={licenseRef}
              onChange={(e) => setLicenseRef(e.target.value)}
              placeholder="PO-2026-0042"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            />
          </div>

          <div className="md:col-span-2 flex flex-wrap items-center gap-3">
            <button
              type="submit"
              data-testid="invoice-generate-btn"
              className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold cursor-pointer"
            >
              Generate Printable Invoice
            </button>
            {invoiceHtml && invoiceMeta && (
              <button
                type="button"
                onClick={() =>
                  downloadTextFile(`${invoiceMeta.invoiceNumber}.html`, invoiceHtml, 'text/html;charset=utf-8')
                }
                className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-xs font-semibold cursor-pointer"
              >
                Download Invoice HTML
              </button>
            )}
          </div>
        </form>

        {invoiceError && (
          <div
            role="alert"
            className="rounded-lg border border-rose-700/60 bg-rose-950/60 px-3 py-2 text-xs text-rose-200"
          >
            {invoiceError}
          </div>
        )}

        <div data-testid="invoice-preview" className="space-y-3">
          {invoiceHtml && invoiceMeta ? (
            <>
              <div className="rounded-lg border border-slate-800 bg-slate-950 px-4 py-3 text-xs text-slate-200 flex flex-wrap items-center justify-between gap-2">
                <span>
                  Invoice <strong>{invoiceMeta.invoiceNumber}</strong> · {invoiceMeta.productName} ($
                  {invoiceMeta.amountUsd.toFixed(2)})
                </span>
                <span>
                  Billed to: <strong>{invoiceMeta.buyerName}</strong> ({invoiceMeta.buyerEmail})
                </span>
              </div>
              <iframe
                title="Generated B2B Invoice Preview"
                sandbox=""
                srcDoc={invoiceHtml}
                className="w-full h-[520px] rounded-lg border border-slate-700 bg-white"
              />
            </>
          ) : (
            <div className="rounded-lg border border-dashed border-slate-800 p-6 text-center text-xs text-slate-500">
              Fill buyer name and email above, then click Generate Printable Invoice to render your local B2B invoice preview.
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
