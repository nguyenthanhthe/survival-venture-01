import { describe, expect, it } from 'vitest';
import { renderInvoiceHtml } from '../src/index.js';

describe('@suite/reporters renderInvoiceHtml', () => {
  it('emits self-contained strict-CSP Print-PDF B2B invoice HTML with zero scripts and zero external URLs', () => {
    const html = renderInvoiceHtml({
      invoiceNumber: 'ZE-20261127-SUITETEAM',
      issueDate: '2026-11-27',
      buyerName: 'Ada Lovelace',
      buyerEmail: 'ada@acme.example',
      buyerCompany: 'Analytical Engines Inc.',
      buyerTaxId: 'US-98-7654321',
      productName: 'ZeroEgress Suite Bundle Team',
      tier: 'team',
      seats: 10,
      amountUsd: 1499.5,
      licenseReference: 'ZS1.demo-ref',
    });

    expect(html.startsWith('<!DOCTYPE html>')).toBe(true);
    expect(html).toContain(
      'meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; img-src data:; base-uri \'none\'; form-action \'none\';"',
    );
    expect(html).toContain('@media print');
    expect(html).not.toMatch(/<script\b/i);
    expect(html).not.toMatch(/https?:\/\//i);

    expect(html).toContain('ZE-20261127-SUITETEAM');
    expect(html).toContain('Ada Lovelace');
    expect(html).toContain('Analytical Engines Inc.');
    expect(html).toContain('US-98-7654321');
    expect(html).toContain('10 seats');
    expect(html).toContain('$1,499.50');
    expect(html).toContain('ZS1.demo-ref');
  });

  it('omits optional fields cleanly and clamps invalid seats/amounts gracefully', () => {
    const html = renderInvoiceHtml({
      invoiceNumber: 'ZE-001',
      issueDate: '2026-11-27',
      buyerName: 'Grace Hopper',
      buyerEmail: 'grace@example.org',
      productName: 'RedacTrail Pro',
      tier: 'pro',
      seats: -5,
      amountUsd: Number.NaN,
    });

    expect(html).toContain('1 seat');
    expect(html).toContain('$0.00');
    expect(html).not.toContain('undefined');
    expect(html).not.toContain('Tax ID / VAT / EIN');
    expect(html).toContain('One-Time Perpetual Offline License');
  });

  it('strictly escapes XSS payloads injected into every single string field', () => {
    const payload = '"><script>alert("xss")</script><img src=x onerror=alert(1)>';
    const html = renderInvoiceHtml({
      invoiceNumber: payload,
      issueDate: payload,
      buyerName: payload,
      buyerEmail: payload,
      buyerCompany: payload,
      buyerTaxId: payload,
      productName: payload,
      tier: 'pro',
      seats: 1,
      amountUsd: 29,
      licenseReference: payload,
    });

    expect(html).not.toMatch(/<script\b/i);
    expect(html).not.toContain('<img src=x');
    expect(html).not.toContain('onerror=alert(1)>');
    expect(html).toContain('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;');
  });

  it('handles nullish runtime fields cleanly without throwing TypeError', () => {
    const html = renderInvoiceHtml({
      invoiceNumber: undefined as unknown as string,
      issueDate: null as unknown as string,
      buyerName: undefined as unknown as string,
      buyerEmail: null as unknown as string,
      buyerCompany: 123 as unknown as string,
      buyerTaxId: null as unknown as string,
      productName: undefined as unknown as string,
      tier: '__proto__' as unknown as 'pro',
      seats: Number.NaN,
      amountUsd: -10,
      licenseReference: null as unknown as string,
    });

    expect(html.startsWith('<!DOCTYPE html>')).toBe(true);
    expect(html).toContain('Pro');
    expect(html).toContain('1 seat');
    expect(html).toContain('$0.00');
  });
});
