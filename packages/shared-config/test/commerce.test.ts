import { describe, expect, it } from 'vitest';
import {
  createCommerceConfig,
  DEFAULT_COMMERCE_CONFIG,
  DEFAULT_PRO_REQUEST_ISSUE_URL,
  DEFAULT_SPONSORS_URL,
  detectCommerceProvider,
  getCheckoutUrl,
  hasLiveCheckout,
  normalizeDeployMode,
  resolveCommerceConfig,
  sanitizeHttpsUrl,
} from '../src/index.js';

describe('@suite/config commerce', () => {
  it('exposes ToS-safe oss-demo defaults with empty checkout URLs', () => {
    expect(DEFAULT_COMMERCE_CONFIG.mode).toBe('oss-demo');
    expect(DEFAULT_COMMERCE_CONFIG.provider).toBe('unconfigured');
    expect(DEFAULT_COMMERCE_CONFIG.sponsorsUrl).toBe(DEFAULT_SPONSORS_URL);
    expect(DEFAULT_COMMERCE_CONFIG.proRequestIssueUrl).toBe(DEFAULT_PRO_REQUEST_ISSUE_URL);
    expect(Object.values(DEFAULT_COMMERCE_CONFIG.checkoutUrls).every((u) => u === '')).toBe(true);
    expect(hasLiveCheckout(DEFAULT_COMMERCE_CONFIG)).toBe(false);
  });

  it('normalizes unknown deploy modes safely to oss-demo', () => {
    expect(normalizeDeployMode(undefined)).toBe('oss-demo');
    expect(normalizeDeployMode('')).toBe('oss-demo');
    expect(normalizeDeployMode('oss-demo')).toBe('oss-demo');
    expect(normalizeDeployMode('staging')).toBe('oss-demo');
    expect(normalizeDeployMode('commercial')).toBe('commercial');
    expect(normalizeDeployMode('  COMMERCIAL ')).toBe('commercial');
  });

  it('keeps provider as unconfigured when checkout URLs are empty even if explicit provider is supplied', () => {
    const cfg = createCommerceConfig({ mode: 'commercial', provider: 'polar' });
    expect(cfg.provider).toBe('unconfigured');
    expect(hasLiveCheckout(cfg)).toBe(false);
  });

  it('auto-detects Polar, Creem, and Gumroad from HTTPS URLs and rejects Lemon Squeezy', () => {
    const polarCfg = createCommerceConfig({
      mode: 'commercial',
      checkoutUrls: { suitePro: 'https://buy.polar.sh/polar_cl_example' },
    });
    expect(polarCfg.provider).toBe('polar');

    const creemCfg = createCommerceConfig({
      mode: 'commercial',
      checkoutUrls: { redactrailPro: 'https://checkout.creem.io/prod_123' },
    });
    expect(creemCfg.provider).toBe('creem');

    const gumroadCfg = createCommerceConfig({
      mode: 'commercial',
      checkoutUrls: { pipeguardPro: 'https://zeroegress.gumroad.com/l/pipeguard-pro' },
    });
    expect(gumroadCfg.provider).toBe('gumroad');

    const gumCoCfg = createCommerceConfig({
      mode: 'commercial',
      checkoutUrls: { pipeguardTeam: 'https://gum.co/pipeguard-team' },
    });
    expect(gumCoCfg.provider).toBe('gumroad');

    const customDomainExplicit = createCommerceConfig({
      mode: 'commercial',
      provider: 'creem',
      checkoutUrls: { suiteTeam: 'https://pay.zeroegress.dev/suite-team' },
    });
    expect(customDomainExplicit.provider).toBe('creem');

    const deprecatedProvider = createCommerceConfig({
      mode: 'commercial',
      provider: 'lemonsqueezy',
      checkoutUrls: { suitePro: 'https://zeroegress.lemonsqueezy.com/buy/abc' },
    });
    expect(deprecatedProvider.provider).toBe('unconfigured');
    expect(
      detectCommerceProvider(deprecatedProvider.checkoutUrls, 'lemonsqueezy'),
    ).toBe('unconfigured');
  });

  it('sanitizes and rejects non-HTTPS or XSS-bearing URLs', () => {
    expect(sanitizeHttpsUrl('http://polar.sh/checkout')).toBe('');
    expect(sanitizeHttpsUrl('javascript:alert(1)')).toBe('');
    expect(sanitizeHttpsUrl('data:text/html,<script>alert(1)</script>')).toBe('');
    expect(sanitizeHttpsUrl('not a url')).toBe('');
    expect(sanitizeHttpsUrl('https://buy.polar.sh/ok')).toBe('https://buy.polar.sh/ok');

    const cfg = createCommerceConfig({
      mode: 'commercial',
      sponsorsUrl: 'javascript:alert(1)',
      proRequestIssueUrl: 'http://insecure.example.com',
      checkoutUrls: {
        suitePro: 'javascript:alert(1)',
        redactrailPro: 'http://buy.polar.sh/insecure',
      },
    });
    expect(cfg.sponsorsUrl).toBe(DEFAULT_SPONSORS_URL);
    expect(cfg.proRequestIssueUrl).toBe(DEFAULT_PRO_REQUEST_ISSUE_URL);
    expect(cfg.checkoutUrls.suitePro).toBe('');
    expect(cfg.checkoutUrls.redactrailPro).toBe('');
    expect(cfg.provider).toBe('unconfigured');
  });

  it('enforces GitHub Pages ToS guard: oss-demo mode NEVER reports live checkout even with URLs set', () => {
    const ossWithUrls = createCommerceConfig({
      mode: 'oss-demo',
      checkoutUrls: {
        suitePro: 'https://buy.polar.sh/suite-pro',
        redactrailPro: 'https://buy.polar.sh/rt-pro',
      },
    });
    expect(ossWithUrls.mode).toBe('oss-demo');
    expect(ossWithUrls.provider).toBe('polar');
    expect(hasLiveCheckout(ossWithUrls)).toBe(false);
    expect(hasLiveCheckout(ossWithUrls, 'suitePro')).toBe(false);
    expect(getCheckoutUrl(ossWithUrls, 'suitePro')).toBeNull();
  });

  it('activates live checkout per-SKU in commercial mode', () => {
    const commercialCfg = createCommerceConfig({
      mode: 'commercial',
      checkoutUrls: {
        suitePro: 'https://buy.polar.sh/suite-pro',
      },
    });
    expect(hasLiveCheckout(commercialCfg)).toBe(true);
    expect(hasLiveCheckout(commercialCfg, 'suitePro')).toBe(true);
    expect(hasLiveCheckout(commercialCfg, 'suiteTeam')).toBe(false);
    expect(getCheckoutUrl(commercialCfg, 'suitePro')).toBe('https://buy.polar.sh/suite-pro');
    expect(getCheckoutUrl(commercialCfg, 'suiteTeam')).toBeNull();
  });

  it('resolves both Vite-prefixed and Node env maps cleanly and supports no-arg calls', () => {
    const fromVite = resolveCommerceConfig({
      VITE_DEPLOY_MODE: 'commercial',
      VITE_CHECKOUT_SUITE_PRO: 'https://buy.polar.sh/suite-pro',
      VITE_CHECKOUT_PIPEGUARD_TEAM: 'https://buy.polar.sh/pg-team',
      DEV: true,
    });
    expect(fromVite.mode).toBe('commercial');
    expect(fromVite.provider).toBe('polar');
    expect(getCheckoutUrl(fromVite, 'suitePro')).toBe('https://buy.polar.sh/suite-pro');
    expect(getCheckoutUrl(fromVite, 'pipeguardTeam')).toBe('https://buy.polar.sh/pg-team');

    const fromNode = resolveCommerceConfig({
      DEPLOY_MODE: 'commercial',
      COMMERCE_PROVIDER: 'creem',
      CHECKOUT_REDACTRAIL_PRO: 'https://checkout.creem.io/rt-pro',
    });
    expect(fromNode.mode).toBe('commercial');
    expect(fromNode.provider).toBe('creem');
    expect(getCheckoutUrl(fromNode, 'redactrailPro')).toBe('https://checkout.creem.io/rt-pro');

    const defaultCall = resolveCommerceConfig();
    expect(defaultCall.mode).toBe('oss-demo');
  });
});
