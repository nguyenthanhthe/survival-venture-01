import { describe, expect, it } from 'vitest';
import {
  buildInvoiceDefaults,
  FREE_TIER_SPEC,
  getPricingTier,
  getPricingTiersForProduct,
  PRICING_COMPARISON_ROWS,
  PRICING_TIER_LIST,
  PRICING_TIERS,
  type CommerceSku,
} from '../src/index.js';

describe('@suite/config pricing', () => {
  it('matches exact perpetual pricing, seat counts, and bundle savings', () => {
    expect(PRICING_TIERS.redactrailPro).toMatchObject({
      product: 'redactrail',
      tier: 'pro',
      priceUsd: 29,
      seats: 1,
      billingModel: 'one-time-perpetual',
    });
    expect(PRICING_TIERS.redactrailTeam).toMatchObject({
      product: 'redactrail',
      tier: 'team',
      priceUsd: 99,
      seats: 10,
      billingModel: 'one-time-perpetual',
    });
    expect(PRICING_TIERS.pipeguardPro).toMatchObject({
      product: 'pipeguard',
      tier: 'pro',
      priceUsd: 39,
      seats: 1,
      billingModel: 'one-time-perpetual',
    });
    expect(PRICING_TIERS.pipeguardTeam).toMatchObject({
      product: 'pipeguard',
      tier: 'team',
      priceUsd: 129,
      seats: 10,
      billingModel: 'one-time-perpetual',
    });
    expect(PRICING_TIERS.suitePro).toMatchObject({
      product: 'suite',
      tier: 'pro',
      priceUsd: 59,
      seats: 1,
      savingsUsd: 9,
      recommended: true,
      billingModel: 'one-time-perpetual',
    });
    expect(PRICING_TIERS.suiteTeam).toMatchObject({
      product: 'suite',
      tier: 'team',
      priceUsd: 149,
      seats: 10,
      savingsUsd: 79,
      billingModel: 'one-time-perpetual',
    });
  });

  it('indexes all 6 SKUs cleanly via PRICING_TIER_LIST and helpers', () => {
    const allSkus: CommerceSku[] = [
      'redactrailPro',
      'redactrailTeam',
      'pipeguardPro',
      'pipeguardTeam',
      'suitePro',
      'suiteTeam',
    ];
    expect(PRICING_TIER_LIST).toHaveLength(6);
    for (const sku of allSkus) {
      expect(getPricingTier(sku)).toBe(PRICING_TIERS[sku]);
    }
    expect(getPricingTiersForProduct('redactrail')).toHaveLength(2);
    expect(getPricingTiersForProduct('pipeguard')).toHaveLength(2);
    expect(getPricingTiersForProduct('suite')).toHaveLength(2);
  });

  it('provides Free tier spec and comparison rows covering all three product scopes', () => {
    expect(FREE_TIER_SPEC.priceUsd).toBe(0);
    expect(FREE_TIER_SPEC.billingModel).toBe('free-forever');
    const scopes = new Set(PRICING_COMPARISON_ROWS.map((r) => r.tool));
    expect(scopes.has('redactrail')).toBe(true);
    expect(scopes.has('pipeguard')).toBe(true);
    expect(scopes.has('suite')).toBe(true);
  });

  it('builds deterministic InvoiceInput defaults and omits blank optional buyer fields', () => {
    const minimal = buildInvoiceDefaults('suiteTeam', {
      buyerName: '  Ada Lovelace  ',
      buyerEmail: '  ada@acme.example  ',
      buyerCompany: '   ',
      buyerTaxId: '',
      licenseReference: '   ',
      issueDate: '2026-11-27',
    });
    expect(minimal).toEqual({
      invoiceNumber: 'ZE-20261127-SUITETEAM',
      issueDate: '2026-11-27',
      buyerName: 'Ada Lovelace',
      buyerEmail: 'ada@acme.example',
      productName: 'ZeroEgress Suite Bundle Team',
      tier: 'team',
      seats: 10,
      amountUsd: 149,
    });
    expect('buyerCompany' in minimal).toBe(false);
    expect('buyerTaxId' in minimal).toBe(false);
    expect('licenseReference' in minimal).toBe(false);

    const full = buildInvoiceDefaults('redactrailPro', {
      buyerName: 'Grace Hopper',
      buyerEmail: 'grace@navy.example',
      buyerCompany: 'Compiler Labs LLC',
      buyerTaxId: 'US-12-3456789',
      licenseReference: 'ZS1.demo',
      invoiceNumber: 'INV-2026-0042',
      issueDate: '2026-12-01',
    });
    expect(full).toEqual({
      invoiceNumber: 'INV-2026-0042',
      issueDate: '2026-12-01',
      buyerName: 'Grace Hopper',
      buyerEmail: 'grace@navy.example',
      buyerCompany: 'Compiler Labs LLC',
      buyerTaxId: 'US-12-3456789',
      productName: 'RedacTrail Pro',
      tier: 'pro',
      seats: 1,
      amountUsd: 29,
      licenseReference: 'ZS1.demo',
    });
  });
});
